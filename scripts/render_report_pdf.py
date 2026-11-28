import json
from pathlib import Path
from xml.sax.saxutils import escape
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Image,PageBreak,Table,TableStyle
from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
from reportlab.lib.enums import TA_JUSTIFY
from reportlab.lib import colors
R=Path(__file__).resolve().parents[1]; data=json.loads((R/'docs/report_content.json').read_text(encoding='utf-8'))
styles=getSampleStyleSheet(); styles.add(ParagraphStyle(name='Academic',fontName='Times-Roman',fontSize=10,leading=12,spaceAfter=6,alignment=TA_JUSTIFY)); styles['Title'].fontName='Times-Bold'; styles['Heading2'].fontName='Times-Bold'
story=[Paragraph('Evidence-Grounded Cybersecurity<br/>Vulnerability Knowledge Graph',styles['Title']),Paragraph('Task 1: Build the Initial Knowledge Graph',styles['Heading2']),Paragraph('Huang Danyang | 17 November 2026',styles['Normal']),Spacer(1,18)]
for title,body in data['sections']:
    if title.startswith('3.'):
        from reportlab.graphics.shapes import Drawing,Rect,String,Line,Polygon
        drawing=Drawing(495,90)
        for j,label in enumerate(['Vendor','Product','Vulnerability','Weakness']):
            x=j*128; drawing.add(Rect(x,40,105,30,fillColor=colors.white,strokeColor=colors.black)); drawing.add(String(x+52,51,label,textAnchor='middle',fontName='Times-Roman',fontSize=10))
            if j<3:
                drawing.add(Line(x+105,55,x+126,55));drawing.add(Polygon([x+126,55,x+121,58,x+121,52],fillColor=colors.black));drawing.add(String(x+108,25,['LISTS','AFFECTED_BY','HAS_CWE'][j],fontSize=7,textAnchor='middle'))
        story.append(drawing)
    if title.startswith('5.'):
        stats=json.loads((R/'results/task1_full/statistics.json').read_text(encoding='utf-8'))
        t=Table([['Entity / relation','Measured count']]+[[k,str(v)] for k,v in {**stats['entity_counts'],**stats['relationship_counts']}.items()],colWidths=[300,150]); t.setStyle(TableStyle([('LINEBELOW',(0,0),(-1,0),1,colors.black),('LINEBELOW',(0,-1),(-1,-1),1,colors.black),('FONTNAME',(0,0),(-1,-1),'Times-Roman'),('BOTTOMPADDING',(0,0),(-1,-1),6)]));story.extend([t,Spacer(1,10)])
    if title.startswith('7.'):
        import csv
        checks=list(csv.DictReader((R/'docs/manual_source_check.csv').open(encoding='utf-8-sig')))
        t=Table([['Human-check candidate','Status']]+[[r['cve'],r['status']] for r in checks],colWidths=[300,150],repeatRows=1);t.setStyle(TableStyle([('LINEBELOW',(0,0),(-1,0),1,colors.black),('FONTNAME',(0,0),(-1,-1),'Times-Roman'),('BOTTOMPADDING',(0,0),(-1,-1),4)]));story.extend([t,Spacer(1,10)])
    story.append(Paragraph(escape(title),styles['Heading2']))
    for line in body.split('\n'): story.append(Paragraph(escape(line),styles['Academic']))
story.append(Paragraph('Appendix A. Frozen-source SHA-256',styles['Heading2']))
for name,m in data['manifest']['files'].items():
    story.append(Paragraph(escape(name),styles['Academic'])); story.append(Paragraph(m['sha256'][:32]+'<br/>'+m['sha256'][32:],styles['Code']))
story.append(Paragraph('Production note: this PDF is rendered with ReportLab from the same measured-content source as the supplied LaTeX file. A LaTeX engine was not available on the authoring host; LaTeX compilation has not been claimed.',styles['Academic']))
for name in ['en_dashboard','zh_graph','ru_Q1','cwe502_before','cwe502_dragging','cwe502_settled']:
    p=R/'results/task1_full/ui_final'/f'{name}.png'
    if p.exists():
        from PIL import Image as PILImage
        img=PILImage.open(p).convert('L'); gray=p.with_name(name+'_grayscale.png'); img.save(gray)
        story.extend([PageBreak(),Paragraph('Appendix: actual interface - '+name,styles['Heading2']),Image(str(gray),width=min(480,620*img.width/img.height),height=min(620,480*img.height/img.width)),Paragraph('Actual browser screenshot; grayscale conversion only. The interface uses measured frozen-source results.',styles['Academic'])])
def footer(c,doc):
    c.setFont('Times-Roman',9); c.drawString(46,30,'Huang Danyang | Evidence-Grounded KEV | Task 1'); c.drawRightString(550,30,str(doc.page))
SimpleDocTemplate(str(R/'docs/Task1_Report_Huang_Danyang.pdf'),pagesize=(595.28,841.89),rightMargin=46,leftMargin=46,topMargin=42,bottomMargin=48).build(story,onFirstPage=footer,onLaterPages=footer)
print('PDF generated')



