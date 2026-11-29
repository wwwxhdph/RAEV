"""Host-issued exact source spans."""
import hashlib, re

def evidence_catalog(authorities):
    catalog = {}
    for sid, text in sorted(authorities.items()):
        # Exact contiguous sentence spans; retain offsets and source identity.
        for match in re.finditer(r'[^.!?\n]+(?:[.!?]+|$)', text):
            start, end = match.span()
            while start < end and text[start].isspace(): start += 1
            quote = text[start:end]
            if len(quote.strip()) < 8: continue
            ref = hashlib.sha256((sid+'\0'+str(start)+'\0'+quote).encode()).hexdigest()
            catalog[ref] = dict(source_id=sid, start=start, end=end, quote=quote)
    return catalog
