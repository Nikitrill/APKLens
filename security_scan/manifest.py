"""Structured Android manifest and network security configuration checks."""
import re
import xml.etree.ElementTree as ET

ANDROID = '{http://schemas.android.com/apk/res/android}'

# id -> (title, severity, description, recommendation)
CHECKS = {
    'drozer.component.unprotected': ('Экспортированный компонент без permission', 'medium',
        'Компонент доступен другим приложениям без manifest permission; проверки внутри кода ещё могут защищать его.',
        'Отключите ненужный экспорт или ограничьте доступ и проверьте авторизацию вызывающего.'),
    'drozer.component.permission': ('Экспорт с permission требует проверки', 'info',
        'Permission не доказано ограничивает доступ доверенными приложениями.',
        'Проверьте определение permission, его protectionLevel и проверки вызывающего.'),
    'drozer.provider.unprotected': ('Экспортированный Provider: незащищённая операция', 'medium',
        'Чтение или запись не ограничены permission на уровне Provider; path-permission и проверки кода требуют отдельного анализа.',
        'Задайте readPermission/writePermission, ограничьте экспорт и проверьте path-permission.'),
    'drozer.provider.permission': ('Provider: проверить permission операции', 'info',
        'Для операции задано permission без доказанного ограничения по подписи.',
        'Проверьте protectionLevel и разрешения на каждый URI.'),
    'drozer.provider.grants': ('Широкая область предоставления URI-доступа', 'info',
        'Provider разрешает выдачу доступа к URI. Это возможность, а не подтверждённая утечка.',
        'Проверьте выдаваемые URI, флаги Intent и срок предоставления доступа.'),
    'drozer.component.deeplink': ('Внешняя точка входа через deep link', 'info',
        'Экспортированная Activity принимает browsable Intent.',
        'Проверяйте scheme/host/path, входные параметры и авторизацию; используйте verified App Links.'),
}


def attr(element, name, default=None):
    return element.get(ANDROID + name, default)


def parse_xml(text):
    if re.search(r'<!\s*(?:DOCTYPE|ENTITY)', text, re.I):
        raise ValueError('XML с DTD/ENTITY не анализируется')
    return ET.fromstring(text)


def signature(permission, definitions):
    if not permission or permission not in definitions:
        return False
    level = definitions[permission]
    try:
        # Base protection, ignoring flags. signatureOrSystem is intentionally not considered safe.
        return int(level, 0) & 15 == 2
    except ValueError:
        return level.split('|')[0].strip() == 'signature'


def analyze(text, path, emit):
    root = parse_xml(text)
    if root.tag != 'manifest':
        raise ValueError('Корневой XML-элемент не manifest')
    app = root.find('application')
    if app is None:
        raise ValueError('В манифесте отсутствует application')
    limitations = []
    sdk_node = root.find('uses-sdk')
    try:
        target = int(attr(sdk_node, 'targetSdkVersion', attr(sdk_node, 'minSdkVersion', '1'))) if sdk_node is not None else 1
    except (ValueError, TypeError):
        target = None
        limitations.append('targetSdkVersion не удалось определить: неявный exported требует ручной проверки.')
    definitions = {attr(p, 'name'): attr(p, 'protectionLevel', 'normal') for p in root.findall('permission')}
    def qualified(name):
        name = name or ''
        package = root.get('package', '')
        if name.startswith('.'):
            return package + name
        return package + '.' + name if name and '.' not in name else name

    def add(rule_id, element, evidence, severity=None):
        title, default_severity, description, recommendation = CHECKS[rule_id]
        emit(rule_id, title, severity or default_severity, path, None, evidence,
             description, recommendation, 'medium', element)

    if attr(app, 'enabled') == 'false':
        return root, limitations

    for component in app:
        kind = component.tag
        if kind not in ('activity', 'activity-alias', 'service', 'receiver', 'provider'):
            continue
        name = attr(component, 'name', '(без имени)')
        location = f'application/{kind}[@android:name="{name}"]'
        if attr(component, 'enabled') == 'false':
            continue
        if attr(component, 'enabled', '').startswith('@') or attr(app, 'enabled', '').startswith('@'):
            limitations.append(f'{name}: enabled из ресурса не разрешён.')
        exported = attr(component, 'exported')
        has_filters = component.find('intent-filter') is not None
        if exported is None:
            if kind == 'provider':
                if target is None:
                    continue
                public = target < 17
            elif has_filters and target is not None and target >= 31:
                limitations.append(f'{name}: отсутствует обязательный exported при targetSdkVersion={target}.')
                continue
            elif has_filters and target is None:
                continue
            else:
                public = has_filters
        elif exported in ('true', 'false'):
            public = exported == 'true'
        else:
            limitations.append(f'{name}: exported не является литералом true/false.')
            continue

        permission = attr(component, 'permission', attr(app, 'permission', ''))
        if kind == 'activity-alias' and attr(component, 'permission') is None:
            target_name = attr(component, 'targetActivity')
            target_activity = next((a for a in app.findall('activity') if qualified(attr(a, 'name')) == qualified(target_name)), None)
            if target_activity is not None:
                permission = attr(target_activity, 'permission', attr(app, 'permission', ''))
            else:
                limitations.append(f'{name}: targetActivity не найден, permission alias не разрешён.')
        if kind == 'provider' and attr(component, 'grantUriPermissions') == 'true':
            add('drozer.provider.grants', location, 'android:grantUriPermissions="true"')
        if not public:
            continue
        if kind == 'provider':
            for operation in ('read', 'write'):
                required = attr(component, operation + 'Permission', permission)
                if signature(required, definitions):
                    continue
                rule = 'drozer.provider.permission' if required else 'drozer.provider.unprotected'
                add(rule, location, f'exported=true (effective); {operation} permission={required or "отсутствует"}')
        elif not signature(permission, definitions):
            launcher = any(f.find("category[@" + ANDROID + "name='android.intent.category.LAUNCHER']") is not None for f in component.findall('intent-filter'))
            rule = 'drozer.component.permission' if permission else 'drozer.component.unprotected'
            add(rule, location, f'exported=true (effective); permission={permission or "отсутствует"}',
                'info' if launcher else None)
        if kind in ('activity', 'activity-alias'):
            if any(attr(c, 'name') == 'android.intent.category.BROWSABLE' for c in component.iter('category')):
                add('drozer.component.deeplink', location, 'exported=true (effective); category=BROWSABLE')
    return root, limitations

