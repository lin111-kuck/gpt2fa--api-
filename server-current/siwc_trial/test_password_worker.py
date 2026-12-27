import unittest
from password_worker import diagnostic


class DiagnosticTests(unittest.TestCase):
    def test_dependency_error_is_separate_from_security_rejection(self):
        value=diagnostic('未找到可用的 Python curl_cffi 环境 TOSUB2_PYTHON',1)
        self.assertEqual(value['reason'],'password_runtime_dependency_missing')

    def test_no_raw_secrets_or_extra_json_fields_are_retained(self):
        value=diagnostic('secret-password and https://example.invalid/?code=secret\n'
                '[SIWC_DIAG]{"stage":"password","result":"started","secret":"sensitive"}\n'
                '[SIWC_DIAG]{"stage":"navigate","result":"failed","http_status":403,"url":"secret"}\n'
                '[SIWC_DIAG]{"stage":"secret-stage","result":"failed"}\nForbidden',1)
        self.assertEqual(value['events'],[{'stage':'password','result':'started'},
                                         {'stage':'navigate','result':'failed','http_status':403}])
        self.assertEqual(value['reason'],'siwc_official_security_verification_required')
        self.assertNotIn('secret',str(value))

    def test_workspace_and_totp_errors_are_preserved(self):
        self.assertEqual(diagnostic('SIWC_WORKSPACE_MISMATCH',1)['reason'],'workspace_mismatch')
        self.assertEqual(diagnostic('2FA key was rejected',1)['reason'],'totp_rejected')

    def test_completed_password_flow_is_not_reported_as_failure(self):
        self.assertEqual(diagnostic('',0)['reason'],'password_flow_completed')

    def test_final_consent_is_distinct_from_security_check(self):
        value=diagnostic('[SIWC_DIAG]{"stage":"continue","result":"succeeded","page_kind":"consent","native_form":true,"submit_control":true,"html":"secret"}\nSIWC_INTERACTION_REQUIRED',1)
        self.assertEqual(value['reason'],'official_consent_required')
        self.assertNotIn('secret',str(value))

    def test_consent_server_error_is_distinct_from_local_failure(self):
        value=diagnostic('[SIWC_DIAG]{"stage":"consent","result":"failed","http_status":500}\nSIWC_CONSENT_HTTP_ERROR',1)
        self.assertEqual(value['reason'],'official_consent_upstream_error')

    def test_consent_response_is_structure_only(self):
        value=diagnostic('[SIWC_DIAG]{"stage":"consent_response","result":"failed","http_status":500,"response_kind":"html","response_server_error":true,"response_session_expired":false,"response_form_invalid":false,"response_redirect":false,"html":"secret session","cookie":"secret"}',1)
        self.assertEqual(value['events'][0]['response_kind'],'html')
        self.assertTrue(value['events'][0]['response_server_error'])
        self.assertNotIn('secret',str(value))


if __name__=='__main__':
    unittest.main()
