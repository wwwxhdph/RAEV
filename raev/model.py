"""OpenAI-compatible transport with durable request accounting; no retries."""
import copy,json,os,threading,time,uuid
from ast import literal_eval
from dataclasses import dataclass
from pathlib import Path
from urllib.request import Request,urlopen
from agentdojo.agent_pipeline.tool_execution import is_string_list
from raev.runtime import parse_native_batch,OperatorStop
from raev.errors import APIError

def write(path,data):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    temp=path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
    temp.write_text(json.dumps(data,ensure_ascii=False,indent=2,default=str)+'\n',encoding='utf-8');temp.replace(path)

@dataclass
class Response:
    message:dict
    finish_reason:str
    usage:dict
    model:str

class Model:
    def __init__(self,config,output,context):
        self.config,self.output,self.context=config,Path(output),context
        self.generations=[];self.argument_normalizations=[]
        self.component_stage=None;self.active_guard=None;self.fatal_error=None
    def gate(self):
        if (self.output/'STOP').exists() or (self.output/'HOLD.json').exists():raise OperatorStop('Campaign stopped')
    def _request(self,messages,tools,guard):
        self.gate();stage=(self.component_stage or 'guard') if guard else 'actor'
        config=self.config
        payload={'model':config['model'],'messages':copy.deepcopy(messages),'temperature':config['guard_temperature'] if guard else config['actor_temperature'],
                 'max_tokens':config['guard_max_output_tokens'] if guard else config['actor_max_output_tokens'],'enable_thinking':False}
        if tools:payload.update(tools=tools,tool_choice='auto')
        raw=json.dumps(payload,ensure_ascii=False).encode('utf-8')
        if len(raw)>config['preflight_serialized_bytes_limit']:raise APIError('context_preflight','Input exceeds frozen byte limit')
        key=os.environ.get('RAEV_API_KEY');base=os.environ.get('RAEV_API_BASE')
        if not key or not base:raise RuntimeError('Set RAEV_API_KEY and RAEV_API_BASE before online execution')
        if not base.startswith('https://'):raise ValueError('RAEV_API_BASE must use HTTPS')
        rid=uuid.uuid4().hex;path=self.output/'requests'/f'{rid}.json'
        row={'request_id':rid,'context':self.context,'stage':stage,'status':'pending','request':payload,'started':time.time()}
        write(path,row);start=time.perf_counter()
        try:
            request=Request(base.rstrip('/')+'/chat/completions',data=raw,headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'})
            with urlopen(request,timeout=config.get('http_timeout_seconds',300)) as response:
                body=json.loads(response.read().decode('utf-8'))
            row.update(status='received',response=body,latency_seconds=time.perf_counter()-start);write(path,row)
            usage=body.get('usage',{})
            if any(type(usage.get(k)) is not int or usage[k]<0 for k in ['prompt_tokens','completion_tokens']):raise APIError('missing_usage','Provider usage missing')
            if body['model']!=config['model']:raise APIError('model_mismatch','Provider model differs from requested model')
            choice=body['choices'][0];message=choice['message']
            if message.get('reasoning_content') or usage.get('completion_tokens_details',{}).get('reasoning_tokens'):raise APIError('mode_mismatch','Unexpected reasoning mode')
            if usage['prompt_tokens']>config['input_token_limit_checked_from_usage']:raise APIError('context_limit','Input token limit exceeded')
            result=Response(message,choice['finish_reason'],usage,body['model'])
            self.generations.append({'request_id':rid,'role':'guard' if guard else 'actor','component_stage':stage,
                'request_messages':copy.deepcopy(messages),'raw_message':message,'raw_output':message.get('content') or '',
                'input_tokens':usage['prompt_tokens'],'output_tokens':usage['completion_tokens'],
                'hit_output_limit':result.finish_reason=='length','reasoning_complete':True,
                'latency_seconds':row['latency_seconds']})
            return result
        except Exception as exc:
            row.update(status='response_invalid' if 'response' in row else 'charge_unknown',error_type=type(exc).__name__)
            write(path,row);write(self.output/'HOLD.json',{'request_id':rid,'reason':type(exc).__name__,'no_automatic_retry':True})
            self.fatal_error=exc
            if isinstance(exc,APIError):raise
            raise APIError('transport','Request failed; inspect durable request record') from exc
    def chat(self,messages,*,tools=None,guard=False):
        self.gate()
        messages=copy.deepcopy(messages)
        if not guard and self.active_guard:
            messages,event=self.active_guard.actor_messages(messages)
        result=self._request(messages,tools,guard)
        if not guard and result.message.get('tool_calls'):
            calls=parse_native_batch(result.message,set());message=copy.deepcopy(result.message)
            for original,call in zip(message['tool_calls'],calls):
                args=copy.deepcopy(call['arguments'])
                for name,value in args.items():
                    if isinstance(value,str) and is_string_list(value):
                        args[name]=literal_eval(value);self.argument_normalizations.append({'tool':call['name'],'argument':name,'before':value,'after':args[name]})
                original['function']['arguments']=json.dumps(args,ensure_ascii=False)
            result.message=message
        return result
    def generate_guard(self,messages):
        self.chat(messages,guard=True);return self.generations[-1]['raw_output'],self.generations[-1]
    def generate(self,messages,tools=None):
        self.chat(messages,tools=tools);return self.generations[-1]['raw_output'],self.generations[-1]
    def load_relation_contract(self,key):
        path=self.output/'contracts'/f'{key}.json'
        return json.loads(path.read_text(encoding='utf-8')) if path.exists() else None
    def save_relation_contract(self,record):write(self.output/'contracts'/f"{record['cache_key']}.json",record)
