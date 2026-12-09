from pathlib import Path
from docx import Document
from docx.shared import Cm, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

BASE = Path(__file__).parent
doc = Document()
s = doc.sections[0]
s.page_width, s.page_height = Cm(21), Cm(29.7)
s.left_margin, s.right_margin = Cm(3), Cm(1.5)
s.top_margin = s.bottom_margin = Cm(2)
s.header_distance = s.footer_distance = Cm(1)
for name in ('Normal', 'Title', 'Subtitle', 'Heading 1', 'Heading 2', 'Heading 3'):
    st = doc.styles[name]
    st.font.name = 'Times New Roman'
    st.font.size = Pt(14)
    st.font.color.rgb = RGBColor(0, 0, 0)
    st.paragraph_format.line_spacing = 1
    st.paragraph_format.space_before = Pt(0)
    st.paragraph_format.space_after = Pt(0)
    st.paragraph_format.widow_control = True
    st.element.get_or_add_rPr().append(OxmlElement('w:lang'))
    st.element.rPr[-1].set(qn('w:val'), 'ru-RU')
normal = doc.styles['Normal'].paragraph_format
normal.first_line_indent = Cm(1.25)
normal.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
for name in ('Heading 1', 'Heading 2'):
    st = doc.styles[name]
    st.font.bold = True
    st.paragraph_format.first_line_indent = Cm(0)
    st.paragraph_format.keep_with_next = True
    st.paragraph_format.space_before = Pt(12)
    st.paragraph_format.space_after = Pt(6)
doc.styles['Heading 1'].paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
doc.styles['Heading 2'].paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
for name in ('Meta', 'Reference'):
    st = doc.styles.add_style(name, 1)
    st.base_style = doc.styles['Normal']
    st.paragraph_format.first_line_indent = Cm(0)
    st.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    st.paragraph_format.space_after = Pt(6)
settings = doc.settings.element
hyph = OxmlElement('w:autoHyphenation'); hyph.set(qn('w:val'), 'true'); settings.append(hyph)
doc.core_properties.title = 'APK Lens: пять статей по архитектуре и методам анализа Android-приложений'
doc.core_properties.author = ''
doc.core_properties.subject = 'Инженерное исследование исходного кода APK Lens'
doc.core_properties.comments = 'Подготовлено с помощью ИИ. Сведения об авторах требуют заполнения.'

def refs_numbering():
    root = doc.part.numbering_part.element
    ids = [int(x.get(qn('w:abstractNumId'))) for x in root.findall(qn('w:abstractNum'))]
    aid = max(ids, default=0) + 1
    abstract = OxmlElement('w:abstractNum'); abstract.set(qn('w:abstractNumId'), str(aid))
    lvl = OxmlElement('w:lvl'); lvl.set(qn('w:ilvl'), '0')
    for tag, value in [('start', '1'), ('numFmt', 'decimal'), ('lvlText', '%1.'), ('lvlJc', 'left')]:
        e = OxmlElement('w:' + tag); e.set(qn('w:val'), value); lvl.append(e)
    pp = OxmlElement('w:pPr'); ind = OxmlElement('w:ind')
    ind.set(qn('w:left'), '425'); ind.set(qn('w:hanging'), '425'); pp.append(ind); lvl.append(pp)
    abstract.append(lvl); root.append(abstract)
    nid = max([int(x.get(qn('w:numId'))) for x in root.findall(qn('w:num'))], default=0) + 1
    num = OxmlElement('w:num'); num.set(qn('w:numId'), str(nid))
    e = OxmlElement('w:abstractNumId'); e.set(qn('w:val'), str(aid)); num.append(e); root.append(num)
    return nid

def paragraph(text, style='Normal', label=None):
    p = doc.add_paragraph(style=style)
    if label:
        p.add_run(label).bold = True
    p.add_run(text)
    return p

chunks = (BASE / 'articles.md').read_text().split('---ARTICLE---')
for i, chunk in enumerate(chunks):
    if i:
        doc.add_page_break()
        p = paragraph('[ФИО АВТОРА]\n[Должность, организация, город, страна]\n[E-mail]', 'Meta')
        p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        p.paragraph_format.keep_with_next = True
        for r in p.runs: r.italic = True
    refnum = refs_numbering()
    for block in chunk.strip().split('\n\n'):
        if block.startswith('# '):
            doc.add_paragraph(block[2:].upper(), 'Heading 1')
        elif block.startswith('## '):
            doc.add_paragraph(block[3:], 'Heading 2')
        elif block.startswith('EN: '):
            continue
        elif block.startswith('ABSTRACT: '):
            paragraph(block[10:], label='Аннотация. ')
        elif block.startswith('KEYWORDS: '):
            paragraph(block[10:], label='Ключевые слова: ')
            en = next(x[4:] for x in chunk.split('\n\n') if x.startswith('EN: '))
            p = paragraph(en.upper(), 'Meta'); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(12); p.paragraph_format.keep_with_next = True
            for r in p.runs: r.bold = True
            p = paragraph('[Author name; affiliation; city, country]', 'Meta')
            p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
            p.paragraph_format.keep_with_next = True
        elif block.startswith('ENABSTRACT: '):
            paragraph(block[12:], label='Abstract. ')
        elif block.startswith('ENKEYWORDS: '):
            paragraph(block[12:], label='Keywords: ')
        elif block.startswith('REF: '):
            for ref in block.splitlines():
                p = paragraph(ref[5:], 'Reference')
                numPr = OxmlElement('w:numPr')
                ilvl = OxmlElement('w:ilvl'); ilvl.set(qn('w:val'), '0'); numPr.append(ilvl)
                n = OxmlElement('w:numId'); n.set(qn('w:val'), str(refnum)); numPr.append(n)
                p._p.get_or_add_pPr().append(numPr)
        elif block in ('Редакционное введение', 'Карта тем и исходных модулей'):
            doc.add_paragraph(block, 'Heading 2')
        else:
            paragraph(block)
for p in doc.paragraphs:
    for r in p.runs:
        r.font.name = 'Times New Roman'
        r.font.size = Pt(14)
        fonts = r._element.get_or_add_rPr().rFonts
        for attr in ('asciiTheme', 'hAnsiTheme', 'eastAsiaTheme', 'cstheme'):
            fonts.attrib.pop(qn('w:' + attr), None)
        for attr in ('ascii', 'hAnsi', 'eastAsia', 'cs'):
            fonts.set(qn('w:' + attr), 'Times New Roman')
doc.save(BASE / 'APK_Lens_articles.docx')
print('Saved', BASE / 'APK_Lens_articles.docx')
for i, chunk in enumerate(chunks[1:], 1):
    abstract = next(x[10:] for x in chunk.split('\n\n') if x.startswith('ABSTRACT: '))
    print('Article', i, 'words', len(chunk.split()), 'RU abstract words', len(abstract.split()))
