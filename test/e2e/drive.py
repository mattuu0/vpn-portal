#!/usr/bin/env python3
# End-to-end checks against a real OpenVPN server and client. Run through run.sh.
import html,plistlib,base64,hashlib,hmac,http.cookiejar,re,ssl,struct,subprocess,sys,time,urllib.request,urllib.parse,json,os,signal
BASE="https://vpn.test"
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))  # python3 -I drops it
from authenticator import Passkey
def ctx(cert=None,key=None):
    c=ssl.create_default_context(cafile=os.environ["TEST_CA"])
    if cert: c.load_cert_chain(cert,key)
    return c
def browser(cert=None,key=None):
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx(cert,key)),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def req(b,path,data=None,origin=True):
    u=path if path.startswith("http") else BASE+path
    r=urllib.request.Request(u,data=urllib.parse.urlencode(data).encode() if data is not None else None)
    if data is not None and origin: r.add_header("Origin",BASE)
    try:
        x=b.open(r,timeout=20); return x.status,x.read(),x.geturl(),x.headers
    except urllib.error.HTTPError as e: return e.code,e.read(),u,e.headers
def totp(secret,offset=0):
    k=base64.b32decode(secret+"="*(-len(secret)%8)); step=int(time.time()//30)+offset
    h=hmac.new(k,struct.pack(">Q",step),hashlib.sha1).digest(); o=h[-1]&15
    return "%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000)
def api(b,path,data,origin=BASE):
    r=urllib.request.Request(BASE+path,data=json.dumps(data).encode(),headers={"Content-Type":"application/json","Origin":origin})
    try:
        x=b.open(r,timeout=20); return x.status,json.loads(x.read())
    except urllib.error.HTTPError as e:
        body=e.read()
        try: return e.code,json.loads(body)
        except ValueError: return e.code,{"raw":body[:200]}
def accept(b,invite,key,password,**kw):
    path=urllib.parse.urlparse(invite).path
    s,o=api(b,path+"/begin",{"password":password,"confirm":kw.get("confirm",password)})
    if s!=200: return s,o
    return api(b,path+"/finish",{"label":"test key","credential":key.create(o,kw.get("origin",BASE))})
def signin(b,email,password,key,origin=BASE):
    s,o=api(b,"/login/begin",{"email":email,"password":password})
    if s!=200 or "publicKey" not in o: return s,o
    return api(b,"/login/finish",{"credential":key.get(o,origin)})
def check(name,cond,extra=""):
    print(("PASS " if cond else "FAIL ")+name, "" if cond else extra); 
    if not cond: global failed; failed=True
failed=False; finish={}
invite=re.search(r"https://vpn.test/invite/\S+",open("setup.log").read()).group(0)
admin=browser(); admin_key=Passkey()
s,body,_,h=req(admin,invite)
check("invite page asks for a passkey", b"data-passkey" in body and b"/static/passkey.js" in body)
check("security headers", "default-src 'none'" in h["Content-Security-Policy"] and "script-src 'self';" in h["Content-Security-Policy"] and h["Strict-Transport-Security"])
s,body,*_=req(browser(),"/static/passkey.js"); check("script is served", s==200 and b"navigator.credentials" in body)
pw="correct horse battery staple"
s,o=accept(admin,invite,admin_key,"short"); check("short password refused",s==400,(s,o))
s,o=accept(admin,invite,Passkey(),pw,origin="https://evil.example"); check("passkey made for another site is refused",s==400,(s,o))
s,o=accept(admin,invite,admin_key,pw); check("invite accepted with a passkey",s==200 and o.get("redirect")=="/",(s,o))
s,body,u,_=req(admin,"/"); check("signed in",u==BASE+"/" and "ホーム".encode() in body,u)
s,*_=req(browser(),invite); check("invite is single use",s==404,s)
s,body,u,_=req(browser(),"/users"); check("anonymous is sent to login",u==BASE+"/login")
b=browser(); s,o=api(b,"/login/begin",{"email":"admin@example.com","password":pw}); check("password alone is not a login", s==200 and "publicKey" in o and req(b,"/")[2]==BASE+"/login",(s,o))
assertion=admin_key.get(o,BASE)
s,o=api(b,"/login/finish",{"credential":assertion}); check("password+passkey login",s==200,(s,o))
s,o=api(b,"/login/finish",{"credential":assertion}); check("a passkey answer cannot be replayed",s==401,(s,o))
s,o=signin(browser(),"admin@example.com",pw,Passkey()); check("unknown passkey is refused",s==401,(s,o))
s,o=signin(browser(),"admin@example.com",pw,admin_key,origin="https://evil.example"); check("answer from another site is refused",s==401,(s,o))
r=urllib.request.Request(BASE+"/users",data=urllib.parse.urlencode({"email":"x@example.com","login":"password"}).encode(),headers={"Origin":"https://evil.example","Sec-Fetch-Site":"cross-site"})
try: admin.open(r); code=200
except urllib.error.HTTPError as e: code=e.code
check("cross-site POST blocked",code==403,code)
# member
s,body,u,_=req(admin,"/users",{"email":"taro@example.com","login":"password","name":""}); check("admin adds a member",s==200 and b"/invite/" in body,(s,body[:200]))
minv=re.search(rb"https://vpn.test/invite/[\w-]+",body).group(0).decode()
member=browser(); member_key=Passkey(); s,o=accept(member,minv,member_key,pw); check("member registers a passkey",s==200,(s,o))
s,body,u,_=req(member,"/users"); check("member cannot open admin pages",s==403)
def device(b,label):
    s,body,u,_=req(b,"/devices",{"label":label}); m=re.search(r"/devices/([\w-]+)$",u)
    assert m,(s,u,body[:300])
    did=m.group(1)
    m=re.search(rb'id="p12-password">([^<]+)<',req(b,f"/devices/{did}?os=mac")[1])
    check("Mac page shows the certificate password with a copy button", m and b'data-copy="p12-password"' in req(b,f"/devices/{did}?os=mac")[1])
    check("Windows and iPhone pages show none", all(b'p12-password' not in req(b,f"/devices/{did}?os={o}")[1] for o in ("windows","iphone")))
    mac=req(b,f"/devices/{did}/certificate-mac.p12")
    ov=req(b,f"/devices/{did}/profile.ovpn"); p12=req(b,f"/devices/{did}/certificate.p12")
    apple=plistlib.loads(req(b,f"/devices/{did}/certificate.mobileconfig")[1])
    payload=apple["PayloadContent"][0]
    check("Apple profile carries the certificate and its password", payload["PayloadType"]=="com.apple.security.pkcs12" and payload["Password"] and apple["PayloadScope"]=="User")
    d=f"{os.getcwd()}/{did}"; os.makedirs(d,exist_ok=True)
    open(d+"/c.ovpn","wb").write(ov[1]); open(d+"/c.p12","wb").write(p12[1]); open(d+"/apple.p12","wb").write(payload["PayloadContent"]); open(d+"/mac.p12","wb").write(mac[1])
    def opens(file,password,*args):
        return subprocess.run(["openssl","pkcs12","-legacy","-in",d+"/"+file,"-passin","pass:"+password,*args],capture_output=True)
    check("profile's certificate opens with its own password", opens("apple.p12",payload["Password"],"-nokeys").returncode==0 and opens("apple.p12","","-nokeys").returncode!=0)
    check("Mac certificate opens with the shown password only", m and opens("mac.p12",m.group(1).decode(),"-nodes").returncode==0 and opens("mac.p12","","-nodes").returncode!=0)
    for args,out in ((["-nokeys","-clcerts"],"web.crt"),(["-nocerts","-nodes"],"web.key")):
        r=opens("c.p12","",*args); assert r.returncode==0,r.stderr
        open(f"{d}/{out}","wb").write(r.stdout)
    return did,d,body,ov[3]["Content-Disposition"]
did,d,page,cd=device(member,"VPN (taro)")
check("download file name", "VPN-taro.ovpn" in cd, cd)
ov=open(d+"/c.ovpn").read()
check("profile has its own tls-crypt-v2 key and no compression", "<tls-crypt-v2>" in ov and "comp" not in ov.replace("decompress",""))
did2,d2,_,_=device(member,"iPad")
ov2=open(d2+"/c.ovpn").read()
block=lambda s,t: re.search(rf"<{t}>(.*?)</{t}>",s,re.S).group(1)
check("each device gets different keys", all(block(ov,t)!=block(ov2,t) for t in ("cert","key","tls-crypt-v2")))
s,*_=req(admin,f"/devices/{did}/profile.ovpn"); check("another user cannot download it",s in (404,410),s)

def connect(d,webdir,expect_login=True,seconds=25,extra=(),then=None):
    log=open(d+"/client.log","w")
    p=subprocess.Popen(["openvpn","--config",d+"/c.ovpn","--dev","null","--ifconfig-noexec","--route-noexec","--setenv","IV_SSO","webauth","--push-peer-info","--connect-retry-max","1","--verb","4",*extra],stdout=log,stderr=subprocess.STDOUT)
    url=None; result="timeout"; end=time.time()+seconds
    while time.time()<end:
        time.sleep(0.5); t=open(d+"/client.log").read()
        if url is None:
            m=re.search(r"WEB_AUTH::(https://[^\s,'\"]+)",t)
            if m:
                url=m.group(1)
                if expect_login:
                    b=browser(webdir+"/web.crt",webdir+"/web.key")
                    s,body,u,_=req(b,url)
                    f=re.search(rb'action="(/authorize\?[^"]+)"',body)
                    if not f: result=f"no login form {s} {u} {body[-600:]!r}"; break
                    s,body,u,_=req(b,html.unescape(f.group(1).decode()),{})
                    finish["page"]=body
                    print("   callback status",s)
        if "Initialization Sequence Completed" in t: result="connected"; break
        if "AUTH_FAILED" in t: result="auth_failed"; break
        if "certificate revoked" in t or "TLS handshake failed" in t: result="tls_failed"; break
        if p.poll() is not None: result="exited"; break
    if then and result=="connected": then()
    p.send_signal(signal.SIGINT); p.wait(10)
    return result,url,open(d+"/client.log").read()
r,url,t=connect(d,d); check("real OpenVPN connects after certificate login",r=="connected",(r,t[-1500:]))
check("the finish page is the portal's own", "認証が完了しました".encode() in finish.get("page",b""), finish.get("page",b"")[:300])
check("the finish page can open the VPN app", b'href="openvpn://"' in finish.get("page",b""))
check("only the listed route is pushed","route 10.20.0.1 255.255.255.255" in t and "redirect-gateway" not in t)
# a certificate of another account must not finish the login
adid,ad,_,_=device(admin,"admin mac")
r,url,t=connect(d,ad); check("someone else's login certificate is rejected",r in ("auth_failed",) or r.startswith("no login"),r)
s,*_=req(member,f"/devices/{did}/revoke",{}); check("member revokes a device",s==200,s)
r,url,t=connect(d,d,seconds=20); check("revoked VPN certificate cannot connect",r!="connected" and url is None,(r,url))
b=browser(d+"/web.crt",d+"/web.key")
s,body,*_=req(b,"/authorize?client_id=openvpn-auth-oauth2&redirect_uri=https%3A%2F%2Fvpn.test%2Foauth2%2Fcallback&response_type=code"); check("revoked login certificate is refused",s==403,s)
r,url,t=connect(d2,d2); check("the other device still connects",r=="connected",(r,t[-800:]))
d3id,d3,_,_=device(member,"laptop")
def revoke_while_connected():
    req(member,f"/devices/{d3id}/revoke",{}); start=len(open(d3+"/client.log").read()); time.sleep(45)
    after=open(d3+"/client.log").read()[start:]
    check("a connected device is cut off at the next key renegotiation",any(x in after for x in ("TLS Error","TLS error","SIGUSR1","AUTH_FAILED")) and "soft reset" in after.lower() or "certificate revoked" in after,after[-1500:])
r,url,t=connect(d3,d3,extra=("--reneg-sec","15"),then=revoke_while_connected); check("third device connects",r=="connected",r)
s,*_=req(admin,"/users/taro/disable",{}); check("admin disables the user",s==200,s)
r,url,t=connect(d2,d2,seconds=20); check("disabled user cannot connect",r!="connected",r)
s,body,u,_=req(member,"/devices"); check("disabled user is signed out",u==BASE+"/login",u)
s,body,*_=req(admin,"/audit"); check("audit log records it","ユーザーを停止".encode() in body and "VPN にログイン".encode() in body)
for p in ("/","/passkeys","/devices","/install?os=mac","/install?os=windows","/install?os=iphone","/users","/users/taro",f"/devices/{adid}"):
    s,body,*_=req(admin,p); check("page "+p,s==200 and body.rstrip().endswith(b"</html>"),s)
# lost device: the administrator re-invites
s,*_=req(admin,"/users/taro/enable",{})
s,body,*_=req(admin,"/users/taro/invite",{}); again=re.search(rb"https://vpn.test/invite/[\w-]+",body).group(0).decode()
s,o=signin(browser(),"taro@example.com",pw,member_key); check("re-invite revokes the lost passkey",s==401,(s,o))
new_key=Passkey(); s,o=accept(browser(),again,new_key,pw); check("re-invited member registers a new passkey",s==200,(s,o))
s,o=signin(browser(),"taro@example.com",pw,new_key); check("new passkey signs in",s==200,(s,o))
# re-inviting yourself must not lock you out before the new passkey exists
s,body,*_=req(admin,"/users/admin/invite",{})
s,o=signin(browser(),"admin@example.com",pw,admin_key); check("own re-invite keeps the current passkey until used",s==200,(s,o))
# an account registered with 0.1.x: password and authenticator app, no passkey
secret="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
path="/var/lib/vpnportal/store.json"; data=json.load(open(path))
for x in data["users"]:
    if x["name"]=="taro": x["totp"]=secret; x["totp_step"]=0; x.pop("passkeys"); x.pop("handle")
open(path,"w").write(json.dumps(data))
old=browser(); s,o=api(old,"/login/begin",{"email":"taro@example.com","password":pw}); check("old account is asked for its code once",s==200 and o.get("code") is True,(s,o))
s,o=api(old,"/login/finish",{"code":totp(secret)}); check("old account signs in with the code",s==200,(s,o))
s,body,u,_=req(old,"/devices"); check("old account must add a passkey first",u==BASE+"/passkeys",u)
s,o=api(old,"/passkeys/begin",{"password":"wrong-password-here"}); check("adding a passkey needs the password",s==401,(s,o))
key=Passkey(); s,o=api(old,"/passkeys/begin",{"password":pw}); s,o=api(old,"/passkeys/finish",{"label":"new","credential":key.create(o,BASE)}); check("old account adds a passkey",s==200,(s,o))
s,body,u,_=req(old,"/devices"); check("then everything opens",u==BASE+"/devices",u)
check("the old code secret is gone",all("totp" not in x for x in json.load(open(path))["users"] if x["name"]=="taro"))
s,o=signin(browser(),"taro@example.com",pw,key); check("and signs in with the passkey",s==200,(s,o))
for i in re.findall(rb'action="(/passkeys/[\w-]+/delete)"',req(old,"/passkeys")[1]):
    s,*_=req(old,i.decode(),{"password":pw}); check("the last passkey cannot be deleted",s==409,s)
last=None
for i in range(7): last=api(browser(),"/login/begin",{"email":"admin@example.com","password":"wrong-wrong-wrong"})[0]
check("brute force is throttled",last==429,last)
print("RESULT", "FAILED" if failed else "ALL PASSED")
