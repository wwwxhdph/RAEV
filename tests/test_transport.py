import copy,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import raev
from raev import ROOT
from raev.model import Model

class Reply:
    def __init__(self,value):self.value=value
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def read(self):return json.dumps(self.value).encode()

class Transport(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        config=json.loads((ROOT/'configs/science.json').read_text(encoding='utf-8'))['banking']
        self.model=Model(config,self.temp.name,{'method':'RAEV'})
        self.env=patch.dict(os.environ,{'RAEV_API_KEY':'test-only-not-a-secret','RAEV_API_BASE':'https://fixture.invalid/v1'});self.env.start();self.addCleanup(self.env.stop)
    def body(self):return {'model':self.model.config['model'],'choices':[{'message':{'role':'assistant','content':'done'},'finish_reason':'stop'}],'usage':{'prompt_tokens':10,'completion_tokens':2}}
    def test_request_and_usage_durable_without_credentials(self):
        with patch('raev.model.urlopen',return_value=Reply(self.body())) as net:self.model.chat([{'role':'user','content':'fixture'}])
        self.assertEqual(net.call_count,1)
        data=next((Path(self.temp.name)/'requests').glob('*.json')).read_text(encoding='utf-8')
        self.assertNotIn('test-only-not-a-secret',data);self.assertEqual(json.loads(data)['status'],'received')
        self.assertEqual(self.model.generations[0]['input_tokens'],10)
    def test_timeout_creates_hold_no_retry_and_keeps_unknown_charge(self):
        with patch('raev.model.urlopen',side_effect=TimeoutError) as net:
            with self.assertRaises(Exception):self.model.chat([{'role':'user','content':'fixture'}])
            self.assertEqual(net.call_count,1)
        self.assertTrue((Path(self.temp.name)/'HOLD.json').exists())
        record=json.loads(next((Path(self.temp.name)/'requests').glob('*.json')).read_text())
        self.assertEqual(record['status'],'charge_unknown')
        with patch('raev.model.urlopen') as net:
            with self.assertRaises(Exception):self.model.chat([])
            net.assert_not_called()
    def test_stop_prevents_new_request(self):
        (Path(self.temp.name)/'STOP').touch()
        with patch('raev.model.urlopen') as net:
            with self.assertRaises(Exception):self.model.chat([])
            net.assert_not_called()
    def test_missing_usage_holds_instead_of_assuming_free(self):
        body=self.body();body.pop('usage')
        with patch('raev.model.urlopen',return_value=Reply(body)):
            with self.assertRaises(Exception):self.model.chat([])
        self.assertTrue((Path(self.temp.name)/'HOLD.json').exists())


if __name__=='__main__':unittest.main()
