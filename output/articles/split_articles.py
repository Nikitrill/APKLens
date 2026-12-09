from pathlib import Path
from docx import Document
from docx.oxml.ns import qn

base = Path(__file__).parent
source = base / 'APK_Lens_articles.docx'
names = ['01_Распознавание_технологий.docx', '02_Маршрутизация_декомпиляции.docx',
         '03_Интеграция_анализаторов_безопасности.docx', '04_Очередь_заданий_SQLite.docx',
         '05_Кэширование_анализа_Ghidra.docx']
out = base / 'separate'
out.mkdir(exist_ok=True)
for i, name in enumerate(names):
    d = Document(source)
    children = list(d.element.body)
    starts = [n for n, e in enumerate(children)
              if ''.join(e.itertext()).startswith('[ФИО АВТОРА]')]
    assert len(starts) == 5, starts
    start = starts[i]
    end = starts[i + 1] if i < 4 else len(children)
    for n, e in enumerate(children):
        if e.tag == qn('w:sectPr'):
            continue
        if not start <= n < end or e.xpath('.//w:br[@w:type="page"]'):
            d.element.body.remove(e)
    d.core_properties.title = next(p.text for p in d.paragraphs if p.style.name == 'Heading 1')
    assert sum(p.text.startswith('Аннотация.') for p in d.paragraphs) == 1
    assert sum(p.text == 'Библиографический список' for p in d.paragraphs) == 1
    assert 'Редакционное введение' not in '\n'.join(p.text for p in d.paragraphs)
    d.save(out / name)
    print(name)
