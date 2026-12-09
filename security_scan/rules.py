"""Original rules: upstream projects are references, not runtime dependencies.

These deliberately report review candidates, not verified exploitable flaws.
Java/Kotlin rules are lexical; APKLeaks rules also inspect text resources.
"""
import re
from dataclasses import dataclass

REFERENCES = {
    'mobsf': 'https://github.com/MobSF/Mobile-Security-Framework-MobSF',
    'apkleaks': 'https://github.com/dwisiswant0/apkleaks',
    'drozer': 'https://github.com/ReversecLabs/drozer',
    'mariana': 'https://github.com/meta/mariana-trench',
    'semgrep': 'https://github.com/semgrep/semgrep',
}
NAMES = {'mobsf': 'MobSF', 'apkleaks': 'APKLeaks', 'drozer': 'Drozer · Static', 'semgrep': 'Semgrep', 'mariana': 'Mariana Trench'}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    pattern: str
    description: str
    recommendation: str
    confidence: str = 'medium'
    secret: bool = False
    requires: str = ''

    @property
    def engine(self):
        return self.id.split('.')[0]


RULES = [
    Rule('drozer.provider.sql', 'Построение SQL конкатенацией', 'medium',
         r'\b(?:rawQuery|execSQL)\s*\(\s*"[^"\n]{0,400}"\s*\+',
         'Найдена конкатенация SQL. Связь с внешним вводом и доступностью Provider не доказана.',
         'Используйте параметры запросов и проверяйте доступ к ContentProvider.', confidence='low'),
    Rule('drozer.ipc.uri', 'Разбор входящего URI', 'info',
         r'\b(?:getLastPathSegment|getPathSegments|openFileHelper)\s*\(',
         'Точка для ручной проверки URI и путей; сама по себе не доказывает traversal.',
         'Проверьте канонический путь, разрешённую директорию и права вызывающего.', confidence='low'),
    Rule('apkleaks.aws', 'AWS access key identifier', 'medium',
         r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b',
         'Найден идентификатор ключа AWS. Наличие secret key и действительность не проверялись.',
         'Проверьте назначение ключа; при раскрытии действующих credentials отзовите их.', secret=True),
    Rule('apkleaks.google', 'Google API key', 'medium',
         r'\bAIza[0-9A-Za-z_-]{35}\b',
         'Ключ клиента может быть публичным; риск зависит от API и ограничений ключа.',
         'Проверьте ограничения по API, приложению и сертификату подписи.', secret=True),
    Rule('apkleaks.github', 'GitHub token', 'high',
         r'\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{20,255})\b',
         'Строка похожа на токен GitHub. Действительность не проверялась.',
         'Удалите токен из приложения и отзовите его, если он действующий.', secret=True),
    Rule('apkleaks.slack', 'Slack token', 'high',
         r'\bxox[baprs]-[A-Za-z0-9-]{10,200}\b',
         'Строка похожа на токен Slack. Действительность не проверялась.',
         'Отзовите действующий токен и перенесите привилегированные операции на сервер.', secret=True),
    Rule('apkleaks.private_key', 'Встроенный приватный ключ', 'high',
         r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----',
         'Найден заголовок приватного ключа. Назначение и наличие полного ключа нужно проверить.',
         'Не поставляйте приватные серверные ключи в APK; замените раскрытый ключ.', secret=True),
    Rule('apkleaks.jwt', 'Встроенный JWT', 'medium',
         r'\beyJ[A-Za-z0-9_-]{8,2048}\.[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,2048}\b',
         'Строка похожа на JWT. Подпись, срок действия и права не проверялись.',
         'Проверьте назначение; не включайте пользовательские токены в сборку.', secret=True),
    Rule('apkleaks.assignment', 'Возможный секрет в строковом литерале', 'medium',
         r'''(?i)\b(?:[\w]*(?:password|passwd|api[_-]?key|secret|access[_-]?token|auth[_-]?token))\b["']?\s*[:=]\s*["']([^"'\r\n]{8,256})["']''',
         'Название переменной и строковый литерал похожи на секрет; возможны примеры и публичные ключи.',
         'Проверьте значение и удалите встроенные credentials; клиентское приложение не хранит секреты надёжно.',
         confidence='low', secret=True),
    Rule('apkleaks.xml_secret', 'Возможный секрет в Android-ресурсе', 'medium',
         r'''(?i)<string\s+name\s*=\s*["'][^"']*(?:password|api_key|secret|access_token)[^"']*["'][^>]{0,200}>\s*([^<\r\n]{8,256})\s*</string>''',
         'Имя ресурса указывает на возможный секрет. Публичные API-ключи могут быть допустимы.',
         'Проверьте назначение ресурса и ограничения ключа.', confidence='low', secret=True),
    Rule('apkleaks.url', 'URL / endpoint', 'info',
         r'''https?://[^\s<>"'`\\\x00-\x1f]{3,500}''',
         'Инвентаризация адресов. Наличие URL не является уязвимостью; запросы к адресу не выполнялись.',
         'Проверьте назначение endpoint, TLS и отсутствие секретов в URL.', confidence='high'),
]
COMPILED = [(rule, re.compile(rule.pattern)) for rule in RULES]

# Preserve offsets/newlines while removing comments; retain literals for API arguments.
TOKENS = re.compile(r'"""[\s\S]*?"""|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?(?:\*/|$)')


def code_views(text):
    clean, mask = list(text), list(text)
    for match in TOKENS.finditer(text):
        comment = match.group().startswith(('//', '/*'))
        for i in range(match.start(), match.end()):
            if text[i] != '\n':
                mask[i] = ' '
                if comment:
                    clean[i] = ' '
    return ''.join(clean), ''.join(mask)


def redact(text):
    for rule, pattern in COMPILED:
        if rule.secret:
            text = pattern.sub('[СКРЫТО]', text)
    text = re.sub(r'''(?i)\b\w*(?:password|passwd|api[_-]?key|secret|access[_-]?token|auth[_-]?token)\b["']?\s*[:=]\s*["'][^"'\r\n]*["']''',
                  '[СКРЫТО]', text)
    # URL credentials and query/fragment values can be secrets without recognizable prefixes.
    text = re.sub(r'(https?://)[^/\s:@]+:[^/\s@]+@', r'\1[СКРЫТО]@', text)
    return re.sub(r'([?#])[^\s<>"\']+', r'\1[СКРЫТО]', text)
