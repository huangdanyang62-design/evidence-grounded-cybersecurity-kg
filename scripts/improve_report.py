from pathlib import Path
p=Path('scripts/render_report_pdf.py'); s=p.read_text(encoding='utf-8-sig').replace('Spacer,Image,PageBreak','Spacer,Image,PageBreak,Table,TableStyle')
s=s.replace("for title,body in data['sections']:","""for title,body in data['sections']:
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
        t=Table([['Human-check candidate','Status']]+[[r['cve'],r['status']] for r in checks],colWidths=[300,150]);t.setStyle(TableStyle([('LINEBELOW',(0,0),(-1,0),1,colors.black),('FONTNAME',(0,0),(-1,-1),'Times-Roman'),('BOTTOMPADDING',(0,0),(-1,-1),4)]));story.extend([t,Spacer(1,10)])""")
p.write_text(s,encoding='utf-8')
p=Path('scripts/generate_report.py');s=p.read_text(encoding='utf-8-sig');s=s.replace("tex+='\\\\section*{Frozen-source SHA-256}\\n'", """import csv
tex+='\\\\section*{Measured counts}\\n\\\\begin{tabular}{lr}\\nEntity or relation & Count\\\\\\\\\\n\\\\hline\\n'
for k,value in {**s['entity_counts'],**s['relationship_counts']}.items(): tex+=esc(k)+' & '+str(value)+'\\\\\\\\\\n'
tex+='\\\\end{tabular}\\n\\\\section*{Human source checks}\\n\\\\begin{tabular}{ll}\\nCVE & Status\\\\\\\\\\n\\\\hline\\n'
for r in csv.DictReader((R/'docs/manual_source_check.csv').open(encoding='utf-8-sig')): tex+=esc(r['cve'])+' & Pending\\\\\\\\\\n'
tex+='\\\\end{tabular}\\n'
tex+='\\\\section*{Frozen-source SHA-256}\\n'""")
p.write_text(s,encoding='utf-8')
