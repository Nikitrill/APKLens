"""Language hypotheses and non-executable decompilation plans for APK payloads."""
import re

HERMES_MAGIC = bytes.fromhex('c61fbc03c103191f')


def build_profile(apk, names, valid_dex, frameworks, components):
    languages, artifacts, routes = [], [], []
    framework_names = {x['name'] for x in frameworks}
    component_names = {x['name'] for x in components}

    def language(name, confidence, evidence, limitation):
        languages.append(dict(name=name, confidence=confidence, evidence=evidence,
                              limitation=limitation, scope='APK component; ownership unknown'))

    def route(kind, inputs, tools, result, requirements, status='candidate'):
        routes.append(dict(kind=kind, inputs=inputs, tools=tools, expected_output=result,
                           requirements=requirements, status=status))

    def files(pattern):
        return [p for p in names if re.fullmatch(pattern, p)]

    if valid_dex:
        artifacts.append(dict(format='DEX', files=valid_dex, validation='header only'))
        language('JVM languages (Java / Kotlin / others)', 'unknown', valid_dex,
                 'DEX не сохраняет однозначно исходный язык; отсутствие Kotlin-признаков не доказывает Java.')
        route('android_dex', valid_dex, ['JADX'], 'Java-подобный код',
              ['Полноценный DEX; обфускация и оптимизации могут мешать восстановлению.'])
    if 'Kotlin runtime / metadata' in component_names:
        evidence = next(x['evidence'] for x in components if x['name'] == 'Kotlin runtime / metadata')
        language('Kotlin', 'low', evidence,
                 'Найдена строка Kotlin Metadata: она может принадлежать библиотеке; аннотации классов не разобраны.')

    for technology, lang in [('Flutter', 'Dart'), ('React Native', 'JavaScript'),
                             ('Cordova', 'JavaScript'), ('Capacitor', 'JavaScript'),
                             ('NativeScript', 'JavaScript'), ('Unity', 'C#'),
                             ('.NET / Xamarin / MAUI', 'C# / other .NET languages')]:
        if technology in framework_names:
            finding = next(x for x in frameworks if x['name'] == technology)
            language(lang, 'low' if finding['confidence'] == 'low' else 'medium', finding['evidence'],
                     {'JavaScript': 'Исходником мог быть TypeScript, скомпилированный в JavaScript; без исходников/source maps это не различить.',
                      'C#': 'Вывод по Unity; исходный язык не подтверждён метаданными сборок.'}.get(lang,
                      'Вывод по технологии; это не определяет язык всего приложения.'))

    native = []
    bundles = []
    # Read a bounded prefix only; a filename is not sufficient to identify bytecode.
    candidates = files(r'(?:lib/[^/]+/[^/]+\.so|assets/.+\.(?:js|bundle|hbc|dll)|assemblies/.+\.dll)')
    for p in candidates:
        with apk.open(p) as stream:
            head = stream.read(4096)
        if head.startswith(b'\x7fELF'):
            native.append(p)
        elif head.startswith(HERMES_MAGIC):
            artifacts.append(dict(format='Hermes bytecode', files=[p], validation='magic only'))
            route('hermes_bytecode', [p], ['Hermes hbcdump'], 'Дизассемблированный JavaScript-байткод',
                  ['Подобрать инструмент под версию HBC; исходный JS/TS не восстанавливается точно.'])
            language('JavaScript', 'medium', [p, 'Hermes magic'],
                     'Hermes bytecode; исходником мог быть TypeScript или другой транспилируемый язык.')
        elif p.endswith(('.js', '.bundle')) and head and b'\0' not in head:
            try:
                head.decode('utf-8')
            except UnicodeDecodeError:
                continue
            bundles.append(p)
        elif p.endswith('.dll'):
            artifacts.append(dict(format='assembly candidate', files=[p], validation='filename only'))
            route('managed_assembly', [p], ['ILSpy'], 'C#-представление доступного IL',
                  ['Проверить PE/CLI-заголовки; распаковать или декомпрессировать сборку при необходимости.',
                   'Нативная DLL или AOT без IL этим маршрутом не декомпилируется.'], 'needs_validation')

    if bundles:
        artifacts.append(dict(format='JavaScript text candidate', files=bundles, validation='UTF-8 prefix; no syntax parse'))
        language('JavaScript', 'low', bundles, 'Проверен только текстовый префикс; JS-синтаксис не разобран. TypeScript не исключён.')
        route('javascript_text', bundles, ['extract', 'JavaScript formatter'], 'Читаемый JavaScript',
              ['Проверить синтаксис; использовать source maps, если доступны. Минификация теряет имена.'])
    if native:
        artifacts.append(dict(format='ELF', files=native, validation='magic only'))
        language('Native code: source language unknown', 'unknown', native,
                 'ELF может содержать C, C++, Rust или AOT-код Dart/.NET; C/C++ автоматически не приписывается.')
        route('native_elf', native, ['Ghidra'], 'Ассемблер и C-подобный псевдокод',
              ['Выбрать архитектуру ELF; вывод декомпилятора не доказывает исходный язык.'])

    if 'Flutter' in framework_names:
        app = [p for p in native if p.endswith('/libapp.so')]
        arm64_pair = ['lib/arm64-v8a/libapp.so', 'lib/arm64-v8a/libflutter.so']
        if all(p in native for p in arm64_pair):
            route('dart_aot', arm64_pair, ['Blutter'], 'Dart AOT: дизассемблирование, объекты и символы',
                  ['Проверить поддержку версии Dart; Blutter поддерживает Android arm64.',
                   'Полные исходники Dart не восстанавливаются.'])
        else:
            route('dart_payload', app + files(r'assets/flutter_assets/.*(?:kernel_blob\.bin|snapshot.*)'),
                  ['manual inspection'], 'Определение Dart AOT/kernel/snapshot и совместимого анализатора',
                  ['Для стандартного маршрута Blutter нужны ELF libapp.so и libflutter.so в arm64-v8a.'], 'needs_inspection')
    il2cpp = [p for p in native if p.endswith('/libil2cpp.so')]
    if il2cpp:
        metadata = files(r'.*/global-metadata\.dat')
        route('unity_il2cpp', il2cpp + metadata, ['Il2CppDumper', 'Ghidra'],
              'Метаданные C# и анализ нативных тел методов; не исходный C#',
              ['Нужны совместимые libil2cpp.so и global-metadata.dat; проверить версию и защиту метаданных.'],
              'candidate' if metadata else 'missing_inputs')
    stores = files(r'(?:assets/)?assemblies/.*\.blob|lib/[^/]+/libassemblies\..*\.so')
    if stores:
        route('dotnet_assembly_store', stores, ['version-matched .NET Android assembly extractor', 'ILSpy'],
              'Извлечённые сборки и C#-представление IL, если IL сохранён',
              ['Определить версию и формат assembly store; AOT-only требует нативного анализа.'], 'needs_inspection')
    route('android_resources', ['AndroidManifest.xml'], ['Apktool'], 'Ресурсы, XML и smali при наличии DEX',
          ['Apktool не восстанавливает исходный язык приложения.'])
    return dict(languages=languages, artifacts=artifacts, decompilation_plan=routes,
                primary_language='unknown',
                language_summary='Языки указаны по компонентам. Основной код приложения и библиотеки пока не разделяются.')
