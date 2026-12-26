"""Read a single official HTML consent form without executing page scripts."""
import json
import re
import sys
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

ORIGIN = 'https://auth.openai.com'
POSITIVE = {'continue', 'allow', 'authorize', 'accept', 'agree', 'confirm',
            'continue with chatgpt', '继续', '允许', '授权', '同意', '确认'}


class ConsentFormError(ValueError):
    pass


class Forms(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.current = None
        self.button = None
        self.inert = 0
        self.controls = []

    def handle_starttag(self, tag, pairs):
        if tag in {'script', 'style', 'template', 'noscript'}:
            self.inert += 1
            return
        if self.inert:
            return
        attrs = {key: value if value is not None else '' for key, value in pairs}
        if len(attrs) != len(pairs):
            raise ConsentFormError('SIWC_CONSENT_DUPLICATE_ATTRIBUTE')
        if tag == 'base':
            raise ConsentFormError('SIWC_CONSENT_BASE_UNSUPPORTED')
        if tag == 'form':
            if self.current is not None:
                raise ConsentFormError('SIWC_CONSENT_NESTED_FORM')
            self.current = {'attrs': attrs, 'fields': [], 'buttons': [], 'unsupported': False}
            self.forms.append(self.current)
            return
        if tag not in {'input','button','select','textarea','fieldset'}:return
        control={'tag':tag,'kind':attrs.get('type','submit' if tag=='button' else 'text').lower(),
                 'attrs':attrs,'owner':self.current,
                 'disabled':'disabled' in attrs or attrs.get('aria-disabled','').lower()=='true',
                 'text':attrs.get('value','') if tag=='input' else ''}
        self.controls.append(control)
        if tag=='button' and control['kind']=='submit':self.button=control

    def attach(self, strict=True):
        # HTML allows a submit button to appear before its associated form.
        for control in self.controls:
            attrs=control['attrs'];owner=control['owner']
            if 'form' in attrs:
                matches=[f for f in self.forms if f['attrs'].get('id')==attrs['form']]
                if len(matches)!=1:
                    if strict and not control['disabled']:raise ConsentFormError('SIWC_CONSENT_EXTERNAL_CONTROL')
                    continue
                owner=matches[0]
            if owner is None:continue
            tag=control['tag'];kind=control['kind']
            if tag=='fieldset':
                if control['disabled']:owner['unsupported']=True
                continue
            if control['disabled']:continue
            if tag in {'select','textarea'}:
                owner['unsupported']=True;continue
            if kind=='submit':owner['buttons'].append(control);continue
            if tag=='button' or kind in {'button','reset'}:continue
            if kind in {'checkbox','radio'} and 'checked' not in attrs:
                if 'required' in attrs:owner['unsupported']=True
                continue
            if not attrs.get('name'):continue
            if kind in {'hidden','checkbox','radio'}:
                owner['fields'].append([attrs['name'],attrs.get('value','on' if kind!='hidden' else '')])
            elif (kind=='text' and attrs['name']=='agent_name'
                  and 0<len(attrs.get('value','').strip())<=256
                  and not re.search(r'[\r\n\x00]',attrs['value'])):
                # The official registration consent supplies this editable
                # display name. Preserve it as a normal browser submission.
                owner['fields'].append([attrs['name'],attrs['value']])
            else:owner['unsupported']=True

    def handle_data(self, value):
        if not self.inert and self.button is not None:
            self.button['text'] += value

    def handle_endtag(self, tag):
        if tag in {'script', 'style', 'template', 'noscript'}:
            self.inert = max(0, self.inert - 1)
        elif not self.inert:
            if tag == 'button':
                self.button = None
            elif tag == 'form':
                self.current = None
                self.button = None


def consent_form(page_url, html):
    page = urlsplit(page_url)
    if (page.scheme != 'https' or page.netloc != 'auth.openai.com'
            or page.fragment or not page.path.endswith('/consent')):
        raise ConsentFormError('SIWC_CONSENT_PAGE_INVALID')
    if not isinstance(html, str) or len(html) > 2 * 1024 * 1024:
        raise ConsentFormError('SIWC_CONSENT_HTML_INVALID')
    parser = Forms()
    parser.feed(html)
    parser.attach()
    choices = []
    for form in parser.forms:
        attrs = form['attrs']
        if (attrs.get('method', 'get').lower() != 'post' or form['unsupported']
                or attrs.get('enctype', 'application/x-www-form-urlencoded') != 'application/x-www-form-urlencoded'
                or attrs.get('target', '_self') != '_self'):
            continue
        action = urljoin(page_url, attrs.get('action') or page_url)
        target = urlsplit(action)
        if (target.scheme != 'https' or target.netloc != 'auth.openai.com'
                or target.path != page.path or target.fragment):
            continue
        for button in form['buttons']:
            b = button['attrs']
            if any(key in b for key in ('formaction', 'formmethod', 'formenctype', 'formtarget', 'formnovalidate')):
                continue
            label = re.sub(r'\s+', ' ', button['text']).strip().casefold()
            if label not in POSITIVE:
                continue
            fields = list(form['fields'])
            if b.get('name'):
                fields.append([b['name'], b.get('value', '')])
            if len(fields) > 100 or any(len(k) > 256 or len(v) > 32768 for k, v in fields):
                raise ConsentFormError('SIWC_CONSENT_FIELDS_INVALID')
            choices.append({'action': action, 'fields': fields})
    if len(choices) != 1:
        raise ConsentFormError('SIWC_CONSENT_FORM_AMBIGUOUS')
    return choices[0]


def form_summary(page_url, html):
    """Structure only: never return field values, page text or URL queries."""
    parser=Forms()
    try:parser.feed(html);parser.attach(strict=False)
    except (ValueError,TypeError):return {'parseable':False}
    def name(value):return value if re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',value) else 'other'
    def label(value):
        text=re.sub(r'\s+',' ',value).strip()
        return text if re.fullmatch(r'[A-Za-z\u4e00-\u9fff ,.!?，。！？()（）-]{1,120}',text) else 'other'
    forms=[]
    for f in parser.forms:
        a=f['attrs'];target=urlsplit(urljoin(page_url,a.get('action') or page_url));page=urlsplit(page_url)
        buttons=[]
        for b in f['buttons']:
            decision=b['attrs'].get('value','')
            buttons.append({'label':label(b['text']),
                            'name':name(b['attrs'].get('name','')),
                            'decision':decision if decision in {'allow','accept','approve','continue','confirm','deny','reject','cancel'} else 'other',
                            'attribute_names':sorted(name(k) for k in b['attrs'])})
        forms.append({'method':a.get('method','get') if a.get('method','get') in {'get','post','GET','POST'} else 'other',
                      'same_action_origin':target.scheme=='https' and target.netloc=='auth.openai.com',
                      'same_action_path':target.path==page.path,
                      'enctype_default':a.get('enctype','application/x-www-form-urlencoded')=='application/x-www-form-urlencoded',
                      'target_self':a.get('target','_self')=='_self',
                      'unsupported_control':f['unsupported'],
                      'field_names':[name(k) for k,_ in f['fields']], 'buttons':buttons})
    return {'parseable':True,'forms':forms,'controls':[
        {'tag':c['tag'],'kind':name(c['kind']),'disabled':c['disabled'],
         'name':name(c['attrs'].get('name','')),'required':'required' in c['attrs'],
         'readonly':'readonly' in c['attrs'],'value_empty':not c['attrs'].get('value','')}
        for c in parser.controls]}


if __name__ == '__main__':
    try:
        value = json.load(sys.stdin)
        print(json.dumps(consent_form(value['page_url'], value['html'])))
    except (ConsentFormError, ValueError, KeyError, TypeError) as exc:
        code = str(exc) if isinstance(exc, ConsentFormError) else 'SIWC_CONSENT_PARSE_FAILED'
        shape=form_summary(value.get('page_url',''),value.get('html','')) if isinstance(locals().get('value'),dict) else {}
        print(json.dumps({'error': code,'form_shape':shape}))
        sys.exit(1)
