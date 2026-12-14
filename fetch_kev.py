"""Daily job: pulls the official CISA Known Exploited Vulnerabilities list
and writes alerts.json. No AI needed, so every word traces to a source."""
import json, urllib.request
URL="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
data=json.load(urllib.request.urlopen(URL,timeout=60))
items=sorted(data["vulnerabilities"],key=lambda v:v["dateAdded"],reverse=True)[:60]
out=[{"id":v["cveID"],"vendor":v["vendorProject"],"product":v["product"],
 "name":v["vulnerabilityName"],"added":v["dateAdded"],"desc":v["shortDescription"],
 "action":v["requiredAction"],"due":v["dueDate"],
 "ransomware":v.get("knownRansomwareCampaignUse","Unknown")=="Known"} for v in items]
json.dump({"updated":data.get("dateReleased","")[:10],"source":"CISA KEV","alerts":out},open("alerts.json","w"),indent=1)
print("wrote",len(out),"alerts")
