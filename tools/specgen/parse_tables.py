"""Extracts all HTML tables from an OASIS KMIP spec HTML file as JSON (list of tables with preceding heading)."""
import html, json, re, sys
from html.parser import HTMLParser

class P(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables=[]; self.stack=[]; self.cell=None; self.row=None
        self.heading=''; self.inh=False; self.htext=''; self.last_text=''
    def handle_starttag(self,tag,a):
        if tag=='table':
            self.stack.append({'heading':self.heading,'caption':self.last_text[-200:],'rows':[]})
        elif tag=='tr' and self.stack: self.row=[]
        elif tag in('td','th') and self.stack: self.cell=''
        elif re.fullmatch(r'h[1-6]',tag): self.inh=True; self.htext=''
    def handle_endtag(self,tag):
        if tag=='table' and self.stack:
            t=self.stack.pop(); self.tables.append(t)
        elif tag=='tr' and self.stack and self.row is not None:
            self.stack[-1]['rows'].append(self.row); self.row=None
        elif tag in('td','th') and self.stack and self.cell is not None:
            if self.row is not None: self.row.append(re.sub(r'\s+',' ',self.cell).strip())
            self.cell=None
        elif re.fullmatch(r'h[1-6]',tag):
            self.inh=False; self.heading=re.sub(r'\s+',' ',self.htext).strip()
    def handle_data(self,d):
        if self.cell is not None: self.cell+=d
        if self.inh: self.htext+=d
        if not self.stack and d.strip(): self.last_text=(self.last_text+' '+d.strip())[-400:]

p=P(); p.feed(open(sys.argv[1],encoding='utf-8',errors='replace').read())
json.dump(p.tables,open(sys.argv[2],'w',encoding='utf-8'),indent=0,ensure_ascii=False)
print(len(p.tables))
