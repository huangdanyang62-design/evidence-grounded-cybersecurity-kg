"""Create a small, printable graph traversal figure (optional)."""
import argparse
from pathlib import Path
import sys
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
sys.path.insert(0,str(Path(__file__).resolve().parent))
from kevkg import build, answer_queries


def draw(source, dest, cwe='CWE-79'):
    g,_,_=build(source)
    q=answer_queries(g,top=500,cwe_filter=cwe)
    paths=q['Q2_products_with_selected_cwe']['matches']
    # Put only first four vendors onto the educational figure for readability.
    vendors=sorted(set(v['vendor'] for v in paths))[:4]
    ys={v:3.75-i*1.2 for i,v in enumerate(vendors)}
    fig,ax=plt.subplots(figsize=(13,6.8)); ax.set_xlim(-1.05,10.8);ax.set_ylim(-.4,5.15);ax.axis('off')
    fig.patch.set_facecolor('white');ax.set_facecolor('white')
    cmap={'Vendor':'#dceafb','Product':'#e5f4ee','Vulnerability':'#fff0d8','Weakness':'#f0e6f9'}
    def node(x,y,name,kind,w=1.9):
        rect=FancyBboxPatch((x-w/2,y-.24),w,.48,boxstyle='round,pad=0.06,rounding_size=0.08',
                            linewidth=1.05,edgecolor='#62758a',facecolor=cmap[kind],zorder=4)
        ax.add_patch(rect);ax.text(x,y,name,ha='center',va='center',fontsize=9.1,color='#25364a',zorder=5)
    def arrow(x1,y1,x2,y2):
        ax.add_patch(FancyArrowPatch((x1,y1),(x2,y2),arrowstyle='-|>',mutation_scale=12,
                                     linewidth=1.25,color='#8b9dab',zorder=2))
    ax.text(0,4.9,'Vendor',fontsize=11,fontweight='bold',ha='center',color='#2e465e')
    ax.text(2.75,4.9,'Product',fontsize=11,fontweight='bold',ha='center',color='#2e465e')
    ax.text(5.8,4.9,'Vulnerability',fontsize=11,fontweight='bold',ha='center',color='#2e465e')
    ax.text(9.0,4.9,'Weakness',fontsize=11,fontweight='bold',ha='center',color='#2e465e')
    node(9,1.85,cwe,'Weakness',w=1.6)
    total=0
    for vendor in vendors:
        y=ys[vendor]; matching=[p for p in paths if p['vendor']==vendor]
        products=sorted(set(p['product'] for p in matching))
        node(0,y,vendor,'Vendor',1.75)
        for pi,product in enumerate(products):
            py=y+(pi-(len(products)-1)/2)*.42
            short=product if len(product)<23 else product[:21]+'…'
            node(2.75,py,short,'Product',2.4);arrow(.92,y,1.47,py)
            vulns=[r['cve'] for r in matching if r['product']==product]
            for ci,cve in enumerate(vulns):
                cy=py+(ci-(len(vulns)-1)/2)*.70
                node(5.8,cy,cve,'Vulnerability',2.0);arrow(4.02,py,4.78,cy)
                arrow(6.83,cy,8.12,1.85);total+=1
    fig.text(.5,.95,f'Multi-hop traversal: Vendor → Product → CVE → {cwe}',ha='center',fontsize=16,fontweight='bold',color='#172a43')
    fig.text(.5,.07,f'Curated sample only: {total} source-grounded CVE-to-{cwe} paths shown; not full CISA catalog',ha='center',fontsize=10,color='#546b82')
    dest=Path(dest);dest.parent.mkdir(parents=True,exist_ok=True)
    fig.savefig(dest,bbox_inches='tight',dpi=180,pad_inches=.2)
    plt.close(fig)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--input',required=True);ap.add_argument('--out',required=True);ap.add_argument('--cwe',default='CWE-79');args=ap.parse_args()
    draw(args.input,args.out,args.cwe)
