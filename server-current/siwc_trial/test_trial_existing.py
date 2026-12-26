"""Linux-only restoration checks for the isolated operator trial."""
import copy
import hashlib
import json
import sys
import unittest

if sys.platform == 'win32':
    raise unittest.SkipTest('Linux trial uses fcntl')

from official_bind import Handoff
import trial_existing as trial


class Pilot:
    @staticmethod
    def digest(v):
        return hashlib.sha256(json.dumps(v,sort_keys=True).encode()).hexdigest()


class RestoreTests(unittest.TestCase):
    def setUp(self):
        self.before={
            'accounts':[{'credentials':{'refresh_token':'test-only'},'proxy_id':429,
                         'concurrency':3,'priority':50,'status':'active','schedulable':True}],
            'account_groups':[{'group_id':15}],
            'account_quality_states':[{'quality':False}],
            'scheduled_test_plans':[{'id':2114,'model_id':'test-model','cron_expression':'*/15 * * * *',
                 'max_results':100,'pelican_config':{'quality':{'auto_restore':True,'action':'remove_groups'}}}]
        }
        self.current=copy.deepcopy(self.before)
        self.current['accounts'][0].update(status='inactive',schedulable=False)
        self.current['scheduled_test_plans'][0]['pelican_config']['quality']['auto_restore']=False

    def test_only_owned_isolation_changes_are_restorable(self):
        trial.assert_restorable(Pilot,self.before,self.current)
        trial.assert_restorable(Pilot,self.before,self.before)

    def test_changed_credentials_proxy_groups_or_quality_prevent_rollback(self):
        for table,key,value in [('accounts','credentials',{'refresh_token':'rotated'}),
                               ('accounts','proxy_id',430),('accounts','priority',60),
                               ('account_groups','group_id',31),
                               ('account_quality_states','quality',True)]:
            current=copy.deepcopy(self.current);current[table][0][key]=value
            with self.subTest(table=table,key=key),self.assertRaises(Handoff):
                trial.assert_restorable(Pilot,self.before,current)

    def test_external_test_configuration_changes_prevent_rollback(self):
        for field,value in [('cron_expression','0 * * * *'),('max_results',50),
                            ('pelican_config',{'quality':{'action':'different'}})]:
            current=copy.deepcopy(self.current)
            current['scheduled_test_plans'][0][field]=value
            with self.subTest(field=field),self.assertRaises(Handoff):
                trial.assert_restorable(Pilot,self.before,current)

    def test_test_plan_membership_change_prevents_rollback(self):
        current=copy.deepcopy(self.current);current['scheduled_test_plans']=[]
        with self.assertRaises(Handoff):
            trial.assert_restorable(Pilot,self.before,current)


if __name__=='__main__':
    unittest.main()
