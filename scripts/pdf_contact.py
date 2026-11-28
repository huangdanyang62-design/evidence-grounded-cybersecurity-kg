from PIL import Image,ImageOps,ImageDraw
from pathlib import Path
files=list(Path('tmp/pdfs').glob('upgrade-*.png')); thumbs=[]
for p in files:
 im=Image.open(p); im.thumbnail((380,540)); tile=Image.new('RGB',(400,570),'#ddd');tile.paste(im,(10,20));ImageDraw.Draw(tile).text((10,550),p.name,fill='black');thumbs.append(tile)
out=Image.new('RGB',(400*3,570*((len(thumbs)+2)//3)),'white')
for i,im in enumerate(thumbs):out.paste(im,((i%3)*400,(i//3)*570))
out.save('tmp/pdfs/contact.png')



