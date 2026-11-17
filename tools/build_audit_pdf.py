import os
import re
import html
import subprocess
import sys

def md_to_html(md_text):
    lines = md_text.splitlines()
    out = []
    in_code = False
    code_lang = ''
    code_lines = []
    in_table = False
    table_lines = []
    in_ul = False
    in_ol = False

    def flush_table(t_lines):
        if not t_lines:
            return ''
        h = ['<div class="table-container"><table>']
        is_header = True
        for row in t_lines:
            if re.match(r'^\s*\|?\s*:?-+:?\s*\|', row):
                is_header = False
                continue
            cells = [c.strip() for c in row.split('|')[1:-1]]
            tag = 'th' if is_header else 'td'
            row_html = '<tr>' + ''.join(f'<{tag}>{format_inline(c)}</{tag}>' for c in cells) + '</tr>'
            h.append(row_html)
            if is_header:
                is_header = False
        h.append('</table></div>')
        return '\n'.join(h)

    def format_inline(text):
        # escape html entities first
        # badges
        text = re.sub(r'\bREAL-PROVEN\b', '<span class="badge badge-proven">REAL-PROVEN</span>', text)
        text = re.sub(r'\bREAL-UNPROVEN\b', '<span class="badge badge-unproven">REAL-UNPROVEN</span>', text)
        text = re.sub(r'\bUNSUPPORTED\b', '<span class="badge badge-unsupported">UNSUPPORTED</span>', text)
        text = re.sub(r'\bNOT-RUN\b', '<span class="badge badge-notrun">NOT-RUN</span>', text)
        text = re.sub(r'\bREAL\b', '<span class="badge badge-real">REAL</span>', text)
        text = re.sub(r'\bPARTIAL\b', '<span class="badge badge-partial">PARTIAL</span>', text)
        text = re.sub(r'\bMOCK\b', '<span class="badge badge-mock">MOCK</span>', text)
        text = re.sub(r'\bSIMULATED\b', '<span class="badge badge-simulated">SIMULATED</span>', text)
        text = re.sub(r'\bSTUB\b', '<span class="badge badge-stub">STUB</span>', text)
        text = re.sub(r'\bBROKEN\b', '<span class="badge badge-broken">BROKEN</span>', text)
        # bold
        text = re.sub(r'\*\*(.*?)\*\*', r'<strong>\1</strong>', text)
        # links
        text = re.sub(r'\[(.*?)\]\((.*?)\)', r'<a href="\2">\1</a>', text)
        # code
        text = re.sub(r'`(.*?)`', r'<code>\1</code>', text)
        return text

    for line in lines:
        if line.startswith('```'):
            if in_code:
                in_code = False
                escaped = html.escape('\n'.join(code_lines))
                out.append(f'<pre class="code-{code_lang}"><code>{escaped}</code></pre>')
                code_lines = []
            else:
                if in_table:
                    out.append(flush_table(table_lines))
                    table_lines = []
                    in_table = False
                if in_ul:
                    out.append('</ul>')
                    in_ul = False
                if in_ol:
                    out.append('</ol>')
                    in_ol = False
                in_code = True
                code_lang = line[3:].strip()
            continue

        if in_code:
            code_lines.append(line)
            continue

        if line.strip().startswith('|') and '|' in line.strip()[1:]:
            if in_ul:
                out.append('</ul>')
                in_ul = False
            if in_ol:
                out.append('</ol>')
                in_ol = False
            in_table = True
            table_lines.append(line)
            continue
        elif in_table:
            out.append(flush_table(table_lines))
            table_lines = []
            in_table = False

        if line.startswith('# '):
            if in_ul: out.append('</ul>'); in_ul = False
            if in_ol: out.append('</ol>'); in_ol = False
            out.append(f'<h1>{format_inline(line[2:])}</h1>')
        elif line.startswith('## '):
            if in_ul: out.append('</ul>'); in_ul = False
            if in_ol: out.append('</ol>'); in_ol = False
            out.append(f'<h2>{format_inline(line[3:])}</h2>')
        elif line.startswith('### '):
            if in_ul: out.append('</ul>'); in_ul = False
            if in_ol: out.append('</ol>'); in_ol = False
            out.append(f'<h3>{format_inline(line[4:])}</h3>')
        elif line.startswith('#### '):
            if in_ul: out.append('</ul>'); in_ul = False
            if in_ol: out.append('</ol>'); in_ol = False
            out.append(f'<h4>{format_inline(line[5:])}</h4>')
        elif line.startswith('- ') or line.startswith('* '):
            if in_ol: out.append('</ol>'); in_ol = False
            if not in_ul:
                out.append('<ul>')
                in_ul = True
            out.append(f'<li>{format_inline(line[2:])}</li>')
        elif re.match(r'^\d+\.\s+', line):
            if in_ul: out.append('</ul>'); in_ul = False
            if not in_ol:
                out.append('<ol>')
                in_ol = True
            m = re.match(r'^\d+\.\s+(.*)', line)
            out.append(f'<li>{format_inline(m.group(1))}</li>')
        elif line.strip() == '---':
            if in_ul: out.append('</ul>'); in_ul = False
            if in_ol: out.append('</ol>'); in_ol = False
            out.append('<hr>')
        elif line.strip():
            if in_ul: out.append('</ul>'); in_ul = False
            if in_ol: out.append('</ol>'); in_ol = False
            out.append(f'<p>{format_inline(line)}</p>')
        else:
            if in_ul: out.append('</ul>'); in_ul = False
            if in_ol: out.append('</ol>'); in_ol = False
            out.append('')

    if in_table:
        out.append(flush_table(table_lines))
    if in_ul:
        out.append('</ul>')
    if in_ol:
        out.append('</ol>')

    return '\n'.join(out)

def main():
    md_file = os.path.abspath("AUDIT_REPORT.md")
    html_file = os.path.abspath("AUDIT_REPORT.html")
    pdf_file = os.path.abspath("AUDIT_REPORT.pdf")

    with open(md_file, "r", encoding="utf-8") as f:
        md_text = f.read()

    body_html = md_to_html(md_text)

    full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>KashOS v0.3: Technical Audit & seL4 Integrity Report</title>
<style>
    @page {{
        size: A4;
        margin: 18mm 14mm 18mm 14mm;
        @bottom-right {{
            content: "Page " counter(page) " of " counter(pages);
            font-size: 8pt;
            color: #64748b;
        }}
    }}
    body {{
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
        color: #1e293b;
        line-height: 1.5;
        font-size: 9.5pt;
        background: #ffffff;
        margin: 0;
        padding: 0;
    }}
    h1 {{
        font-size: 19pt;
        color: #0f172a;
        border-bottom: 2px solid #2563eb;
        padding-bottom: 6px;
        margin-top: 0;
        margin-bottom: 8px;
    }}
    h2 {{
        font-size: 13pt;
        color: #1e3a8a;
        border-bottom: 1px solid #e2e8f0;
        padding-bottom: 4px;
        margin-top: 20px;
        margin-bottom: 8px;
        page-break-after: avoid;
    }}
    h3 {{
        font-size: 10.5pt;
        color: #0f172a;
        margin-top: 14px;
        margin-bottom: 5px;
        page-break-after: avoid;
    }}
    h4 {{
        font-size: 9.5pt;
        color: #334155;
        margin-top: 10px;
        margin-bottom: 4px;
    }}
    p {{
        margin-top: 4px;
        margin-bottom: 8px;
        color: #334155;
    }}
    ul, ol {{
        margin-top: 4px;
        margin-bottom: 8px;
        padding-left: 20px;
    }}
    li {{
        margin-bottom: 3px;
        color: #334155;
    }}
    hr {{
        border: 0;
        border-top: 1px solid #cbd5e1;
        margin: 16px 0;
    }}
    .badge {{
        display: inline-block;
        padding: 2px 6px;
        border-radius: 4px;
        font-size: 7.5pt;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }}
    .badge-proven {{ background: #dcfce7; color: #166534; border: 1px solid #86efac; }}
    .badge-unproven {{ background: #fef9c3; color: #854d0e; border: 1px solid #fde047; }}
    .badge-unsupported {{ background: #ffedd5; color: #9a3412; border: 1px solid #fdba74; }}
    .badge-notrun {{ background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }}
    .badge-real {{ background: #dcfce7; color: #166534; border: 1px solid #86efac; }}
    .badge-partial {{ background: #fef9c3; color: #854d0e; border: 1px solid #fde047; }}
    .badge-mock {{ background: #ffedd5; color: #9a3412; border: 1px solid #fdba74; }}
    .badge-simulated {{ background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }}
    .badge-stub {{ background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }}
    .badge-broken {{ background: #fdf2f8; color: #9d174d; border: 1px solid #f472b6; }}

    .table-container {{
        width: 100%;
        margin: 10px 0;
    }}
    table {{
        width: 100%;
        border-collapse: collapse;
        font-size: 7.5pt;
    }}
    tr {{
        page-break-inside: avoid;
    }}
    th, td {{
        padding: 5px 8px;
        border: 1px solid #cbd5e1;
        text-align: left;
        vertical-align: top;
    }}
    th {{
        background-color: #f1f5f9;
        color: #0f172a;
        font-weight: 700;
    }}
    tr:nth-child(even) {{
        background-color: #f8fafc;
    }}
    code {{
        font-family: Consolas, "Courier New", monospace;
        background: #f1f5f9;
        color: #0f172a;
        padding: 1px 4px;
        border-radius: 3px;
        font-size: 8pt;
    }}
    pre {{
        background: #0f172a;
        color: #f8fafc;
        padding: 8px 12px;
        border-radius: 5px;
        font-family: Consolas, "Courier New", monospace;
        font-size: 7.5pt;
        line-height: 1.35;
        overflow-x: auto;
        page-break-inside: avoid;
        margin: 8px 0;
    }}
    pre code {{
        background: transparent;
        color: inherit;
        padding: 0;
        font-size: inherit;
    }}
</style>
</head>
<body>
{body_html}
</body>
</html>
"""

    with open(html_file, "w", encoding="utf-8") as f:
        f.write(full_html)
    print(f"Generated HTML report: {html_file} ({len(full_html)} bytes)")

    browser_candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    ]
    chosen = None
    for b in browser_candidates:
        if os.path.exists(b):
            chosen = b
            break

    if not chosen:
        print("Error: No Chromium browser found.")
        sys.exit(1)

    print(f"Using browser: {chosen}")
    cmd = [
        chosen,
        "--headless",
        "--disable-gpu",
        "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_file}",
        html_file
    ]

    res = subprocess.run(cmd, capture_output=True, text=True)
    if os.path.exists(pdf_file) and os.path.getsize(pdf_file) > 1000:
        print(f"SUCCESS: Generated PDF at: {pdf_file} ({os.path.getsize(pdf_file)} bytes)")
    else:
        print(f"PDF generation failed! Return code: {res.returncode}, Error: {res.stderr}")
        sys.exit(1)

if __name__ == "__main__":
    main()
