#!/usr/bin/env python3
"""xlsx.py: read and write .xlsx workbooks with the standard library only.
  python3 xlsx.py --xlsx FILE    print each sheet as `## sheet` and its rows, tab-separated
  read_xlsx(path) -> [(sheet, [row, ...])]    write_xlsx(path, [(sheet, rows)])  same rows, same bytes
  filtered(path) -> {sheet: autoFilter ref}
Copied from Clear-Sights/hub-reborn check.py."""
import posixpath
import re
import sys
import zipfile
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

NS = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
RNS = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}'


def col(ref):
    n = 0
    for ch in re.match('[A-Z]+', ref).group():
        n = n * 26 + ord(ch) - 64
    return n - 1


def read_xlsx(path):
    """[(sheet name, [row, ...])] in workbook order, from a .xlsx, standard library only."""
    return _read_xlsx(path, read_filters=False)[0]


def read_xlsx_with_filters(path):
    """Return (sheets, filters) from one pass over the workbook."""
    return _read_xlsx(path)


def filtered(path):
    """{sheet name: autoFilter ref} of a .xlsx."""
    return _read_xlsx(path, read_rows=False)[1]


def _worksheet_path(rel):
    """Resolve an internal worksheet target relative to xl/workbook.xml."""
    target = rel.get('Target', '')
    if (rel.get('Type') != RNS[1:-1] + '/worksheet' or rel.get('TargetMode', 'Internal') != 'Internal'
            or target.startswith('//') or any(c in target for c in ':?#\\')
            or target.rsplit('/', 1)[-1] in ('', '.', '..')):
        raise ValueError(f"Invalid worksheet relationship {rel.get('Id')!r}")
    # Keep package-absolute names and the existing xl/ spelling. Normalize without
    # a leading slash so an attempt to climb above the archive root stays visible.
    path = target.removeprefix('/') if target.startswith(('/', 'xl/')) else 'xl/' + target
    path = posixpath.normpath(path)
    if path == '..' or path.startswith('../'):
        raise ValueError(f"Worksheet target {target!r} is outside the package")
    return path


def _read_xlsx(path, *, read_rows=True, read_filters=True):
    def text_runs(element):
        return ''.join(t.text or '' for t in element.iter(NS + 't'))

    with zipfile.ZipFile(path) as z:
        def xml(n):
            return ET.fromstring(z.read(n))
        shared = [text_runs(si) for si in xml('xl/sharedStrings.xml')] \
            if read_rows and 'xl/sharedStrings.xml' in z.namelist() else []
        relationships = {r.get('Id'): r for r in xml('xl/_rels/workbook.xml.rels')}
        out, filters = [], {}
        for sh in xml('xl/workbook.xml').find(NS + 'sheets'):
            name = sh.get('name')
            sheet = xml(_worksheet_path(relationships[sh.get(RNS + 'id')]))
            if read_filters:
                f = sheet.find(NS + 'autoFilter')
                if f is not None:
                    filters[name] = f.get('ref')
            if not read_rows:
                continue
            rows = []
            for r in sheet.iter(NS + 'row'):
                cells = []
                for c in r.iter(NS + 'c'):
                    i = col(c.get('r'))
                    cells += [''] * (i - len(cells) + 1)
                    v = c.find(NS + 'v')
                    if c.get('t') == 's':
                        cells[i] = shared[int(v.text)]
                    elif c.get('t') == 'inlineStr':
                        cells[i] = text_runs(c)
                    elif v is not None:
                        cells[i] = ''.join(v.itertext())
                rows.append(cells)
            out.append((name, rows))
        return out, filters


def write_xlsx(path, sheets, filters=True):
    """Write [(name, rows)] as .xlsx: stored, fixed timestamps, so the same rows give the same bytes."""
    def column(number):
        letters = ''
        while number:
            number, digit = divmod(number - 1, 26)
            letters = chr(65 + digit) + letters
        return letters

    def sheet(rows, auto_filter):
        body = ''.join('<row r="%d">%s</row>' % (n, ''.join(
            '<c r="%s%d" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>' % (column(j), n, escape(v))
            for j, v in enumerate(r, 1))) for n, r in enumerate(rows, 1))
        return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="%s"><sheetData>%s'
                '</sheetData>%s</worksheet>' % (NS[1:-1], body, auto_filter))

    names, worksheets = [], []
    for i, (name, rows) in enumerate(sheets):
        auto_filter = ''
        if filters and rows and rows[0]:
            end = column(len(rows[0])), len(rows)
            auto_filter = '<autoFilter ref="A1:%s%d"/>' % end
            names.append('<definedName name="_xlnm._FilterDatabase" localSheetId="%d" hidden="1">\'%s\'!$A$1:$%s$%d</definedName>'
                         % (i, escape(name.replace("'", "''")), *end))
        worksheets.append(('xl/worksheets/sheet%d.xml' % (i + 1), sheet(rows, auto_filter)))

    head = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    r = 'http://schemas.openxmlformats.org/package/2006/relationships'
    o = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
    files = [('[Content_Types].xml', head + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
              '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
              '<Default Extension="xml" ContentType="application/xml"/>'
              '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
              + ''.join('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % i
                        for i in range(1, len(sheets) + 1)) + '</Types>'),
             ('_rels/.rels', head + '<Relationships xmlns="%s"><Relationship Id="rId1" Type="%s/officeDocument" Target="xl/workbook.xml"/></Relationships>' % (r, o)),
             ('xl/workbook.xml', head + '<workbook xmlns="%s" xmlns:r="%s"><sheets>%s</sheets>%s</workbook>' % (
                 NS[1:-1], o, ''.join('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (escape(n, {'"': '&quot;'}), i, i)
                                      for i, (n, _) in enumerate(sheets, 1)),
                 '<definedNames>%s</definedNames>' % ''.join(names) if names else '')),
             ('xl/_rels/workbook.xml.rels', head + '<Relationships xmlns="%s">%s</Relationships>' % (r, ''.join(
                 '<Relationship Id="rId%d" Type="%s/worksheet" Target="worksheets/sheet%d.xml"/>' % (i, o, i)
                 for i in range(1, len(sheets) + 1))))]
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_STORED) as z:
        for name, data in files + worksheets:
            z.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), data)


def show_xlsx(path):
    for name, rows in read_xlsx(path):
        print('## ' + name)
        for r in rows:
            print('\t'.join(c.replace('\t', ' ').replace('\n', '\\n') for c in r))


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--xlsx':
        show_xlsx(sys.argv[2])
    else:
        print(__doc__)
        sys.exit(2)
