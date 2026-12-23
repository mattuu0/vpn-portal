#!/usr/bin/env python3
# End-to-end checks against a real OpenVPN server and client. Run through run.sh.
import html,base64,hashlib,hmac,http.cookiejar,re,ssl,struct,subprocess,sys,time,urllib.request,urllib.parse,json,os,signal
BASE="https://vpn.test"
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
def check(name,cond,extra=""):
    print(("PASS " if cond else "FAIL ")+name, "" if cond else extra); 
    if not cond: global failed; failed=True
failed=False
invite=re.search(r"https://vpn.test/invite/\S+",open("setup.log").read()).group(0)
admin=browser()
s,body,_,h=req(admin,invite); secret=re.search(rb'<code class="copy">([A-Z2-7]{32})</code>',body).group(1).decode()
check("invite page shows QR", b"data:image/png;base64," in body)
check("security headers", "default-src 'none'" in h["Content-Security-Policy"] and h["Strict-Transport-Security"])
pw="correct horse battery staple"
s,body,u,_=req(admin,invite,{"password":"short","confirm":"short","code":totp(secret)}); check("short password refused",s==400)
s,body,u,_=req(admin,invite,{"password":pw,"confirm":pw,"code":totp(secret,-1)}); check("invite accepted and signed in",s==200 and u==BASE+"/" and "ホーム".encode() in body,(s,u))
s,body,u,_=req(browser(),invite); check("invite is single use",s==404)
s,body,u,_=req(browser(),"/users"); check("anonymous is sent to login",u==BASE+"/login")
s,body,u,_=req(browser(),"/login",{"email":"admin@example.com","password":pw,"code":totp(secret,-1)}); check("used TOTP code cannot be replayed",s==401)
other=browser()
s,body,u,_=req(other,"/login",{"email":"admin@example.com","password":pw,"code":totp(secret)}); check("password+TOTP login",s==200 and u==BASE+"/",(s,u))
r=urllib.request.Request(BASE+"/users",data=urllib.parse.urlencode({"email":"x@example.com","login":"password"}).encode(),headers={"Origin":"https://evil.example","Sec-Fetch-Site":"cross-site"})
try: admin.open(r); code=200
except urllib.error.HTTPError as e: code=e.code
check("cross-site POST blocked",code==403,code)
# member
s,body,u,_=req(admin,"/users",{"email":"taro@example.com","login":"password","name":""}); check("admin adds a member",s==200 and b"/invite/" in body,(s,body[:200]))
minv=re.search(rb"https://vpn.test/invite/[\w-]+",body).group(0).decode()
member=browser(); s,body,_,_=req(member,minv); msec=re.search(rb'<code class="copy">([A-Z2-7]{32})</code>',body).group(1).decode()
req(member,minv,{"password":pw,"confirm":pw,"code":totp(msec)})
s,body,u,_=req(member,"/users"); check("member cannot open admin pages",s==403)
def device(b,label):
    s,body,u,_=req(b,"/devices",{"label":label}); m=re.search(r"/devices/([\w-]+)$",u)
    assert m,(s,u,body[:300])
    did=m.group(1)
    pw=re.search(rb'<code class="copy">([a-z2-9-]{19})</code>',body).group(1).decode()
    ov=req(b,f"/devices/{did}/profile.ovpn"); p12=req(b,f"/devices/{did}/certificate.p12")
    d=f"{os.getcwd()}/{did}"; os.makedirs(d,exist_ok=True)
    open(d+"/c.ovpn","wb").write(ov[1]); open(d+"/c.p12","wb").write(p12[1])
    for args,out in ((["-nokeys","-clcerts"],"web.crt"),(["-nocerts","-nodes"],"web.key")):
        subprocess.run(["openssl","pkcs12","-legacy","-in",d+"/c.p12","-passin","pass:"+pw,*args,"-out",f"{d}/{out}"],check=True,capture_output=True)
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
                    print("   callback status",s)
        if "Initialization Sequence Completed" in t: result="connected"; break
        if "AUTH_FAILED" in t: result="auth_failed"; break
        if "certificate revoked" in t or "TLS handshake failed" in t: result="tls_failed"; break
        if p.poll() is not None: result="exited"; break
    if then and result=="connected": then()
    p.send_signal(signal.SIGINT); p.wait(10)
    return result,url,open(d+"/client.log").read()
r,url,t=connect(d,d); check("real OpenVPN connects after certificate login",r=="connected",(r,t[-1500:]))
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
for p in ("/","/devices","/install?os=mac","/install?os=windows","/install?os=iphone","/users","/users/taro",f"/devices/{adid}"):
    s,body,*_=req(admin,p); check("page "+p,s==200 and body.rstrip().endswith(b"</html>"),s)
last=None
for i in range(7): last=req(browser(),"/login",{"email":"admin@example.com","password":"wrong-wrong-wrong","code":"000000"})[0]
check("brute force is throttled",last==429,last)
print("RESULT", "FAILED" if failed else "ALL PASSED")
