import unittest
from consent_form import ConsentFormError, consent_form

PAGE='https://auth.openai.com/sign-in-with-chatgpt/example/consent'
FORM='''<form method="post"><input type="hidden" name="csrf" value="private&amp;value">
<button name="intent" value="deny">Cancel</button>
<button type="submit" name="intent" value="approve"><span>Continue</span></button></form>'''


class ConsentTests(unittest.TestCase):
    def test_native_form_preserves_csrf_and_only_chosen_submitter(self):
        self.assertEqual(consent_form(PAGE,FORM),{'action':PAGE,'fields':[['csrf','private&value'],['intent','approve']]})

    def test_cross_origin_and_wrong_route_actions_are_rejected(self):
        for action in ['https://example.test/consent','/password','//auth.openai.com.evil.test/consent']:
            with self.subTest(action=action), self.assertRaises(ConsentFormError):
                consent_form(PAGE,FORM.replace('method="post"',f'method="post" action="{action}"'))

    def test_multiple_positive_forms_are_ambiguous(self):
        with self.assertRaises(ConsentFormError):consent_form(PAGE,FORM+FORM)

    def test_cancel_only_or_scripted_form_is_not_submitted(self):
        for html in [FORM.replace('Continue','Cancel'),'<script>'+FORM+'</script>',FORM.replace('method="post"','method="get"')]:
            with self.subTest(html=html), self.assertRaises(ConsentFormError):consent_form(PAGE,html)

    def test_additional_user_choice_requires_review(self):
        with self.assertRaises(ConsentFormError):consent_form(PAGE,FORM.replace('</form>','<select name="workspace"></select></form>'))

    def test_hidden_duplicate_fields_and_checked_inputs_are_preserved(self):
        html=FORM.replace('</form>','<input type="hidden" name="scope" value="one"><input type="hidden" name="scope" value="two"><input type="checkbox" name="yes" checked><input type="checkbox" name="no"></form>')
        self.assertEqual(consent_form(PAGE,html)['fields'],[['csrf','private&value'],['scope','one'],['scope','two'],['yes','on'],['intent','approve']])

    def test_submitter_overrides_and_external_controls_are_rejected(self):
        for html in [FORM.replace('type="submit"','type="submit" formaction="https://evil.test"'),FORM+'<input form="other" name="extra">',FORM.replace('method="post"','method="post" METHOD="get"')]:
            with self.subTest(html=html),self.assertRaises(ConsentFormError):consent_form(PAGE,html)

    def test_non_official_page_is_rejected(self):
        with self.assertRaises(ConsentFormError):consent_form('https://auth.openai.com.evil.test/consent',FORM)


if __name__=='__main__':unittest.main()
