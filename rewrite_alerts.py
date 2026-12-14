"""Rewrites the newest alerts in plain English with a free Gemini key, then
double-checks each rewrite against the CISA source. Writes plain.json.
Needs env GEMINI_API_KEY. Optional: GEMINI_MODEL, MAX_ITEMS."""
import json, os, re, time, urllib.request
KEY=os.environ.get("GEMINI_API_KEY")
MODEL=os.environ.get("GEMINI_MODEL","gemini-2.5-flash")
MAX=int(os.environ.get("MAX_ITEMS","12"))
if not KEY: raise SystemExit("No GEMINI_API_KEY set; skipping rewrite.")

import urllib.error
MODELS=[MODEL]+[m for m in ("gemini-2.5-flash","gemini-flash-latest","gemini-2.0-flash") if m!=MODEL]

def ask(prompt):
    global MODELS
    body=json.dumps({"contents":[{"parts":[{"text":prompt}]}],
      "generationConfig":{"temperature":0.2,"responseMimeType":"application/json"}}).encode()
    last=None
    for m in list(MODELS):
        req=urllib.request.Request(
          f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent",
          body,{"Content-Type":"application/json","x-goog-api-key":KEY})
        try:
            r=json.load(urllib.request.urlopen(req,timeout=90))
            MODELS=[m]  # remember the model that works
            return json.loads(r["candidates"][0]["content"]["parts"][0]["text"])
        except urllib.error.HTTPError as e:
            last=f"model {m}: HTTP {e.code} {e.read().decode()[:300]}"
            print("API ERROR:",last)
            if e.code not in (400,404): break   # quota/auth: other models won't help
    raise RuntimeError(last)

RULES="""You write for people with no technical background (reading level: age 14).
Use ONLY the facts in SOURCE. Never add facts, version numbers, or guesses.
Never describe how to carry out the attack. No code, commands, or URLs.
Do NOT repeat agency jargon such as BOD 26-04, KEV, "stakeholders", "cloud guidance" or "forensics triage".
Translate the required action into plain steps that SOURCE supports: apply the fix or workaround
from the product's maker; if none is available, stop using the product. Say who should act
(for example "if you or your company use this product").
The headline must say what could happen in everyday words (not "Security flaw found in X").
Use one everyday analogy at most. Keep each field under 45 words.
Return JSON: {"headline":"...","what_it_means":"...","what_to_do":"..."}"""

def ok_shape(p,a):
    t=" ".join(str(p.get(k,"")) for k in ("headline","what_it_means","what_to_do"))
    if not all(p.get(k) for k in ("headline","what_it_means","what_to_do")): return False
    if re.search(r"https?://|`|\$ |sudo |curl ",t): return False
    return a["product"].lower() in t.lower() or a["vendor"].lower() in t.lower()

alerts=json.load(open("alerts.json"))["alerts"]
try: plain=json.load(open("plain.json"))
except Exception: plain={}
todo=[a for a in alerts if a["id"] not in plain]
todo.sort(key=lambda a:(not a["ransomware"],a["added"]),reverse=False)
todo=sorted(todo,key=lambda a:a["added"],reverse=True)
todo=sorted(todo,key=lambda a:not a["ransomware"])[:MAX]

for a in todo:
    src=json.dumps({k:a[k] for k in ("vendor","product","name","desc","action")})
    try:
        p=ask(f"{RULES}\nSOURCE: {src}")
        if not ok_shape(p,a): print("shape fail",a["id"]); continue
        # Observe step: independent check against the source
        v=ask('You are a strict fact-checker. Compare REWRITE to SOURCE. Flag only claims that contradict SOURCE or add specific facts it does not contain, attack instructions, or wrong advice. '
              'Plain-language simplifications and analogies are fine. Return JSON {"ok":true|false,"reason":"..."}.\n'
              f"SOURCE: {src}\nREWRITE: {json.dumps(p)}")
        if v.get("ok") is True:
            plain[a["id"]]={k:p[k] for k in ("headline","what_it_means","what_to_do")}
        else: print("rejected",a["id"],v.get("reason"))
    except Exception as e: print("error",a["id"],e)
    time.sleep(5)  # stay under free-tier rate limits
json.dump(plain,open("plain.json","w"),indent=1); open("plain.json","a").write("\n")
print("tried:",len(todo),"| plain summaries saved:",len(plain))
