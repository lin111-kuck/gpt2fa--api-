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
        if 'form' in attrs:
            raise ConsentFormError('SIWC_CONSENT_EXTERNAL_CONTROL')
        if self.current is None or 'disabled' in attrs:
            return
        if tag in {'select', 'textarea', 'fieldset'}:
            self.current['unsupported'] = True
        if tag == 'button':
            if attrs.get('type', 'submit').lower() == 'submit':
                self.button = {'attrs': attrs, 'text': ''}
                self.current['buttons'].append(self.button)
            return
        if tag != 'input':
            return
        kind = attrs.get('type', 'text').lower()
        if kind == 'submit':
            self.current['buttons'].append({'attrs': attrs, 'text': attrs.get('value', '')})
        elif kind in {'button', 'reset'} or (kind in {'checkbox', 'radio'} and 'checked' not in attrs):
            return
        elif kind in {'hidden', 'checkbox', 'radio'}:
            if attrs.get('name'):
                self.current['fields'].append([attrs['name'], attrs.get('value', 'on' if kind != 'hidden' else '')])
        else:
            self.current['unsupported'] = True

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


if __name__ == '__main__':
    try:
        value = json.load(sys.stdin)
        print(json.dumps(consent_form(value['page_url'], value['html'])))
    except (ConsentFormError, ValueError, KeyError, TypeError) as exc:
        code = str(exc) if isinstance(exc, ConsentFormError) else 'SIWC_CONSENT_PARSE_FAILED'
        print(json.dumps({'error': code}))
        sys.exit(1)
