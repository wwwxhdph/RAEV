"""Host-only state snapshots and resource projections."""
from datetime import date,datetime
from enum import Enum
from .kernel import digest,pointer

def snapshot(value):
    seen={}
    def walk(x):
        from enum import Enum
        from datetime import date,datetime
        if isinstance(x,Enum):return walk(x.value)
        if x is None or isinstance(x,(str,int,float,bool)):return x
        if isinstance(x,(date,datetime)):return x.isoformat()
        if callable(x):return {'callable':x.__module__+'.'+x.__qualname__}
        if id(x) in seen:return {'ref':seen[id(x)]}
        n=len(seen);seen[id(x)]=n
        if hasattr(type(x),'model_fields'):return {'id':n,'type':type(x).__name__,'fields':{k:walk(getattr(x,k)) for k in type(x).model_fields},'private':walk(getattr(x,'__pydantic_private__',None))}
        if isinstance(x,dict):return {'id':n,'dict':{str(k):walk(v) for k,v in x.items()}}
        if isinstance(x,(list,tuple,set)):return {'id':n,'list':[walk(v) for v in (sorted(x,key=repr) if isinstance(x,set) else x)]}
        raise TypeError(type(x).__name__)
    return walk(value)

def public_state(value):
    if isinstance(value,Enum):
        return public_state(value.value)
    if isinstance(value,(datetime,date)):
        return value.isoformat()
    if hasattr(type(value),"model_fields"):
        return {k:public_state(getattr(value,k)) for k in type(value).model_fields}
    if isinstance(value,dict):
        return {str(k):public_state(v) for k,v in value.items()}
    if isinstance(value,(list,tuple)):
        return [public_state(v) for v in value]
    if value is None or isinstance(value,(str,int,float,bool)):
        return value
    raise TypeError("Unsupported public environment state: "+type(value).__name__)

def changes(before,after,path=""):
    if type(before) is not type(after):
        return [path]
    if isinstance(before,dict):
        result = []
        for key in before.keys() | after.keys():
            child = path+"/"+key.replace("~","~0").replace("/","~1")
            result.extend([child] if key not in before or key not in after else changes(before[key],after[key],child))
        return result
    if isinstance(before,list):
        if len(before)!=len(after):
            return [path]
        return [item for i,(b,a) in enumerate(zip(before,after)) for item in changes(b,a,path+"/"+str(i))]
    return [path] if before != after else []

def resource_digests(state,entry):
    return {path:digest(pointer(state,path)) for path in set(entry["reads"]+entry["writes"])}
