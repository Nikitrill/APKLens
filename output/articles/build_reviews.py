from pathlib import Path

base = Path(__file__).parent
template = (base / 'build_docx.py').read_text()
header = template.split("chunks = (BASE / 'articles.md')")[0]
body = template[template.index('for i, chunk in enumerate(chunks):'):template.index("doc.save(BASE / 'APK_Lens_articles.docx')")]
body = body.replace('    if i:\n        doc.add_page_break()\n', '    if True:\n')
names = ['01_Декомпиляторы_обзор.docx', '02_Сканеры_уязвимостей_обзор.docx']
out = base / 'reviews'
out.mkdir(exist_ok=True)
for chunk, name in zip((base / 'review_articles.md').read_text().split('---ARTICLE---'), names):
    scope = {'__file__': str(base / 'build_docx.py')}
    exec(header, scope)
    scope['chunks'] = [chunk]
    exec(body, scope)
    doc = scope['doc']
    doc.core_properties.title = next(p.text for p in doc.paragraphs if p.style.name == 'Heading 1')
    assert sum(p.text.startswith('Аннотация.') for p in doc.paragraphs) == 1
    doc.save(out / name)
    abstract = next(p.text for p in doc.paragraphs if p.text.startswith('Аннотация.'))
    print(name, 'abstract words:', len(abstract.split()) - 1)
