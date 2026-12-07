"""Conservative public HTTPS availability monitor. No content extraction."""
import concurrent.futures
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import socket
import ssl
import sys
from pathlib import Path
from urllib.parse import urlsplit

def public_target(raw):
    u=urlsplit(raw)
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.port not in (None,443) or len(raw)>2000:
        raise ValueError("invalid URL")
    host=u.hostname.encode("idna").decode("ascii")
    ips={r[4][0] for r in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
    if not ips or any(not ipaddress.ip_address(x).is_global for x in ips):
        raise ValueError("non-public address")
    return host,sorted(ips)[0],(u.path or "/")+("?" + u.query if u.query else "")

def probe(raw):
    sock=None
    try:
        host,ip,target=public_target(raw)
        sock=socket.create_connection((ip,443),timeout=8)
        sock=ssl.create_default_context().wrap_socket(sock,server_hostname=host)
        sock.settimeout(8)
        # Pin the verified public IP; no redirects, cookies, or authentication.
        sock.sendall(("HEAD "+target+" HTTP/1.1\r\nHost: "+host+"\r\nUser-Agent: TryTV-Availability/1.0\r\nConnection: close\r\n\r\n").encode("ascii"))
        response=http.client.HTTPResponse(sock)
        response.begin()
        status=response.status
        if status==200: return "up","http_200"
        if 500<=status<=599: return "down","http_"+str(status)
        return "unknown","http_"+str(status)
    except (socket.timeout,ConnectionRefusedError,socket.gaierror):
        return "down","connection_unavailable"
    except Exception:
        return "unknown","inconclusive"
    finally:
        if sock:
            try: sock.close()
            except OSError: pass

def update(old,observed,reason,ts):
    row=dict(old or {})
    status=row.get("status","unknown")
    if status not in ("online","maintenance","unknown"): status="unknown"
    fail=min(2,max(0,int(row.get("consecutiveFailures",0) or 0)))
    good=min(2,max(0,int(row.get("consecutiveSuccesses",0) or 0)))
    if observed=="up":
        good=min(2,good+1);fail=0;row["lastHealthyAt"]=ts
        if status!="maintenance" or good>=2: status="online"
    elif observed=="down":
        fail=min(2,fail+1);good=0;row["lastFailureAt"]=ts
        if fail>=2: status="maintenance"
    else:
        fail=good=0
        if status!="maintenance": status="unknown"
    if row.get("maintenanceMode")=="manual": status="maintenance"
    row.update(status=status,observed=observed,reason=reason,checkedAt=ts,
               consecutiveFailures=fail,consecutiveSuccesses=good)
    return row

def run(directory, check=probe):
    registry=json.loads((directory/"approved-sources.json").read_text(encoding="utf-8"))
    source_rows=registry["sources"]
    if registry.get("schema")!=1 or len(source_rows)>200: raise ValueError("invalid registry")
    # Match the JavaScript registry revision using compact UTF-8 JSON.
    canonical=json.dumps(source_rows,ensure_ascii=False,separators=(",",":"))
    # Registry revisions may use JS numeric serialization. Do not publish if mismatch.
    if hashlib.sha256(canonical.encode()).hexdigest()!=registry.get("revision"): raise ValueError("registry revision mismatch")
    file=directory/"source-health.json"
    old=json.loads(file.read_text(encoding="utf-8")).get("sources",{}) if file.exists() else {}
    allowed={r["url"]:r for r in source_rows if r.get("enabled") is True and r.get("review",{}).get("passed") is True and r.get("publicVisible") is not False}
    ts=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    result={}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        jobs={pool.submit(check,url):url for url in allowed}
        for job in concurrent.futures.as_completed(jobs):
            url=jobs[job]
            try: observed,reason=job.result()
            except Exception: observed,reason="unknown","inconclusive"
            result[url]=update(old.get(url),observed,reason,ts)
            result[url]["name"]=allowed[url].get("name","")
    if not result: raise ValueError("empty approved registry")
    doc={"schema":1,"checkedAt":ts,"intervalMinutes":30,"consecutiveFailuresRequired":2,"consecutiveSuccessesRequired":2,
         "sources":dict(sorted(result.items())),"maintenanceSourceUrls":sorted(u for u,s in result.items() if s["status"]=="maintenance")}
    tmp=file.with_suffix(".tmp");tmp.write_text(json.dumps(doc,ensure_ascii=False,indent=2)+"\n",encoding="utf-8");os.replace(tmp,file)
    print(json.dumps({"checked":len(result),"online":sum(s["status"]=="online" for s in result.values()),"unknown":sum(s["status"]=="unknown" for s in result.values()),"maintenance":len(doc["maintenanceSourceUrls"])}))
if __name__=="__main__": run(Path(sys.argv[1]))
