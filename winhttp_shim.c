/*
 * winhttp.dll compatibility shim for Windows 7 SP1 (x64 and x86)
 *
 * Forwards to the real %SystemRoot%\System32\winhttp.dll and adds the Win8.1/10 behaviour that
 * applications written for newer Windows rely on:
 *
 *   - WinHttpOpen(WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY = 4): implemented per request on top of
 *     WinHttpGetIEProxyConfigForCurrentUser + WinHttpGetProxyForUrl (WPAD / PAC / static proxy), with a
 *     short result cache. The real session is opened as DEFAULT_PROXY (0); the per-request result is applied
 *     with WINHTTP_OPTION_PROXY. Explicit proxy options set by the app win over the automatic result.
 *   - WinHttpSetOption: secure-protocol flags are reduced to what Win7 supports (SSL3/TLS1.0/1.1/1.2);
 *     Win10-only options that can be ignored safely (HTTP/2 enable, WebSocket buffer/timeouts) succeed;
 *     everything else fails exactly as on Win7. HTTP/2 and decompression are NOT silently faked.
 *   - WinHttpQueryOption(WINHTTP_OPTION_HTTP_PROTOCOL_USED): reports HTTP/1.1 (0).
 *   - Missing exports: WinHttpReadDataEx, WinHttpCreateProxyResolver, WinHttpGetProxyForUrlEx(2),
 *     WinHttpGetProxyResult, WinHttpFreeProxyResult (async emulation on a worker thread), and the
 *     WinHttpWebSocket* family (stubs returning ERROR_NOT_SUPPORTED so importing apps still load).
 *
 * Diagnostics are OFF by default. Create "winhttp_proxy.cfg" next to this DLL to enable logging to
 * "winhttp_proxy.log": empty/any content = basic (requests, status, failures, no query strings, no headers,
 * no bodies); first word "verbose" = additionally query strings, headers (Cookie/Authorization values
 * redacted), request body and error-response body prefixes. Verbose logs can still contain secrets.
 *
 * Plain C; imports kernel32/user32 and msvcrt (memcpy only).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include <stdarg.h>

#ifndef WINHTTP_FLAG_SECURE
#define WINHTTP_FLAG_SECURE 0x00800000
#endif
#define OPT_PROXY              38
#define OPT_SECURE_PROTOCOLS   84
#define OPT_ENABLE_HTTP_PROTO  133   /* Win10: WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL */
#define OPT_HTTP_PROTO_USED    134   /* Win10: WINHTTP_OPTION_HTTP_PROTOCOL_USED   */
#define OPT_WS_CLOSE_TIMEOUT   115
#define OPT_WS_KEEPALIVE       116
#define OPT_WS_RECV_BUFSIZE    122
#define OPT_WS_SEND_BUFSIZE    123
#define CB_GETPROXYFORURL_COMPLETE 0x01000000
#define ERR_INCORRECT_HANDLE_TYPE  12018
#define SSL_MASK_WIN7 0x0AA8         /* SSL2 0x08 | SSL3 0x20 | TLS1.0 0x80 | TLS1.1 0x200 | TLS1.2 0x800 */

/* Win8+ structures (layout identical to winhttp.h of the Win10 SDK) */
typedef struct { BOOL fProxy; BOOL fBypass; int ProxyScheme; PWSTR pwszProxy; WORD ProxyPort; } PR_ENTRY;
typedef struct { DWORD cEntries; PR_ENTRY *pEntries; } PR_RESULT;

/* ------------------------------------------------------------------ globals */
static HMODULE g_real, g_self;
static CRITICAL_SECTION g_cs, g_lcs;
static int g_log;                       /* 0 off, 1 basic, 2 verbose */
static HANDLE g_lh = INVALID_HANDLE_VALUE;
FARPROC g_p[16];
static const char *g_names[16] = {"WinHttpCreateUrl","WinHttpCrackUrl","WinHttpQueryHeaders","WinHttpGetProxyForUrl","WinHttpSetTimeouts","WinHttpGetDefaultProxyConfiguration","WinHttpGetIEProxyConfigForCurrentUser","WinHttpDetectAutoProxyConfigUrl","WinHttpQueryDataAvailable","WinHttpAutoProxySvcMain","WinHttpTimeFromSystemTime","WinHttpTimeToSystemTime","WinHttpCheckPlatform","WinHttpSetDefaultProxyConfiguration","WinHttpQueryAuthSchemes","WinHttpSetCredentials"};

typedef void* (WINAPI *PFN_OPEN)(LPCWSTR,DWORD,LPCWSTR,LPCWSTR,DWORD);
typedef BOOL  (WINAPI *PFN_CLOSE)(void*);
typedef BOOL  (WINAPI *PFN_SETOPT)(void*,DWORD,LPVOID,DWORD);
typedef BOOL  (WINAPI *PFN_QOPT)(void*,DWORD,LPVOID,LPDWORD);
typedef void* (WINAPI *PFN_CONN)(void*,LPCWSTR,WORD,DWORD);
typedef void* (WINAPI *PFN_OREQ)(void*,LPCWSTR,LPCWSTR,LPCWSTR,LPCWSTR,LPCWSTR*,DWORD);
typedef BOOL  (WINAPI *PFN_SEND)(void*,LPCWSTR,DWORD,LPVOID,DWORD,DWORD,DWORD_PTR);
typedef BOOL  (WINAPI *PFN_RECV)(void*,LPVOID);
typedef BOOL  (WINAPI *PFN_READ)(void*,LPVOID,DWORD,LPDWORD);
typedef BOOL  (WINAPI *PFN_WRITE)(void*,LPCVOID,DWORD,LPDWORD);
typedef BOOL  (WINAPI *PFN_QH)(void*,DWORD,LPCWSTR,LPVOID,LPDWORD,LPDWORD);
typedef BOOL  (WINAPI *PFN_ADDH)(void*,LPCWSTR,DWORD,DWORD);
typedef WINHTTP_STATUS_CALLBACK (WINAPI *PFN_SETCB)(void*,WINHTTP_STATUS_CALLBACK,DWORD,DWORD_PTR);
typedef BOOL  (WINAPI *PFN_GPFU)(void*,LPCWSTR,WINHTTP_AUTOPROXY_OPTIONS*,WINHTTP_PROXY_INFO*);
typedef BOOL  (WINAPI *PFN_IECONF)(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG*);
static PFN_OPEN r_open; static PFN_CLOSE r_close; static PFN_SETOPT r_setopt; static PFN_QOPT r_qopt;
static PFN_CONN r_conn; static PFN_OREQ r_oreq; static PFN_SEND r_send; static PFN_RECV r_recv;
static PFN_READ r_read; static PFN_WRITE r_write; static PFN_QH r_qh; static PFN_ADDH r_addh;
static PFN_SETCB r_setcb; static PFN_GPFU r_gpfu; static PFN_IECONF r_ieconf;

/* ------------------------------------------------------------------ tables (guarded by g_cs) */
typedef struct { void *h; int autop; int async; WINHTTP_STATUS_CALLBACK cb; DWORD cbflags; } SESS;
typedef struct { void *h; void *sess; WCHAR host[128]; WORD port; } CON;
typedef struct { void *h; void *sess; char verb[12]; WCHAR host[128]; WORD port; WCHAR path[400]; DWORD flags;
                 int proxy_done, bad, dumped; } REQ;
typedef struct RES { LONG ref; void *sess; WINHTTP_STATUS_CALLBACK cb; DWORD cbflags; PR_RESULT result; DWORD err; int have; } RES;
typedef struct { WCHAR key[200]; DWORD tick; DWORD type; WCHAR proxy[256]; WCHAR bypass[256]; int valid; } PC;
typedef struct { DWORD type; WCHAR proxy[256]; WCHAR bypass[256]; } PINFO;
#define NSESS 32
#define NCON  64
#define NREQ  256
#define NRES  16
#define NPC   16
#define PC_TTL_MS 300000
static SESS g_sess[NSESS]; static int g_si;
static CON  g_con[NCON];   static int g_ci;
static REQ  g_req[NREQ];   static int g_ri;
static RES *g_res[NRES];
static PC   g_pc[NPC];     static int g_pci;
static void *g_psess;      /* private synchronous session used for proxy resolution */

/* ------------------------------------------------------------------ logging */
static void L(const char *fmt, ...){
  char buf[1100]; int len; va_list ap; SYSTEMTIME t; DWORD w;
  if(!g_log || g_lh==INVALID_HANDLE_VALUE) return;
  GetLocalTime(&t); len=wsprintfA(buf,"%02d:%02d:%02d [%lu] ",t.wHour,t.wMinute,t.wSecond,GetCurrentThreadId());
  va_start(ap,fmt); wvsprintfA(buf+len,fmt,ap); va_end(ap);
  len=lstrlenA(buf); buf[len++]='\r'; buf[len++]='\n';
  EnterCriticalSection(&g_lcs); WriteFile(g_lh,buf,len,&w,NULL); LeaveCriticalSection(&g_lcs);
}
static void clean(char *s){ for(;*s;s++){ unsigned char c=(unsigned char)*s; if(c=='\n') *s='|'; else if(c=='\r') *s=' '; else if(c<0x20||c==0x7f) *s='.'; } }
static void w2a(LPCWSTR w, int wl, char *o, int cap){
  int n; o[0]=0; if(!w) return; if(wl<0) wl=lstrlenW(w); if(wl>(cap-1)/3) wl=(cap-1)/3; if(wl<=0) return;
  n=WideCharToMultiByte(CP_UTF8,0,w,wl,o,cap-1,NULL,NULL); if(n<0) n=0; o[n]=0; clean(o);
}
static void bytes2a(const void *b, DWORD len, char *o, int cap){
  DWORD i,n=len<(DWORD)(cap-1)?len:(DWORD)(cap-1); const unsigned char *p=(const unsigned char*)b;
  for(i=0;i<n;i++) o[i]=(char)p[i];
  o[n]=0; clean(o);
}
static void hex24(const void *b, DWORD len, char *o){
  static const char hx[]="0123456789abcdef"; DWORD i,n=len<24?len:24; const unsigned char *p=(const unsigned char*)b;
  for(i=0;i<n;i++){ o[i*2]=hx[p[i]>>4]; o[i*2+1]=hx[p[i]&15]; }
  o[n*2]=0;
}
/* replace values of Cookie/Set-Cookie/Authorization/Proxy-Authorization headers (input already clean()ed, '|' separated) */
static void redact(char *s, int cap){
  static const char *k[]={"cookie:","set-cookie:","authorization:","proxy-authorization:"};
  char t[512]; int o=0,i; char *p=s;
  while(*p && o<(int)sizeof t-24){
    char *e=p; int hit=0,j;
    while(*e && *e!='|') e++;
    for(i=0;i<4;i++){ int kl=lstrlenA(k[i]); if((e-p)>=kl && CompareStringA(LOCALE_INVARIANT,NORM_IGNORECASE,p,kl,k[i],kl)==CSTR_EQUAL){ hit=kl; break; } }
    if(hit){ for(j=0;j<hit;j++) t[o++]=p[j]; t[o++]=' '; t[o++]='<'; t[o++]='r'; t[o++]='e'; t[o++]='d'; t[o++]='a'; t[o++]='c'; t[o++]='t'; t[o++]='e'; t[o++]='d'; t[o++]='>'; }
    else { for(j=0;p+j<e && o<(int)sizeof t-24;j++) t[o++]=p[j]; }
    if(*e=='|'){ t[o++]='|'; p=e+1; } else p=e;
  }
  t[o]=0; for(i=0;i<cap-1 && t[i];i++) s[i]=t[i]; s[i]=0;
}
static void hdr2a(LPCWSTR w, DWORD wl, char *o, int cap){ w2a(w,(wl==(DWORD)-1)?-1:(int)wl,o,cap); redact(o,cap); }
/* "VERB host/path" ; the query string is shown only in verbose mode */
static void req_desc(const REQ *q, char *o, int cap){
  char host[128], path[300], *qm; (void)cap;
  w2a(q->host,-1,host,sizeof host); w2a(q->path,-1,path,sizeof path);
  if(g_log<2){ for(qm=path;*qm;qm++) if(*qm=='?'){ qm[1]='.'; qm[2]='.'; qm[3]=0; break; } }
  wsprintfA(o,"%s %s%s",q->verb,host,path);
}
static void init_log(void){
  char dir[MAX_PATH*2], p[MAX_PATH*2+32], b[16], *s; HANDLE h; DWORD n=0;
  if(!GetModuleFileNameA(g_self,dir,sizeof dir)) return;
  s=dir+lstrlenA(dir); while(s>dir && s[-1]!='\\') s--; *s=0;
  lstrcpyA(p,dir); lstrcatA(p,"winhttp_proxy.cfg");
  h=CreateFileA(p,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);
  if(h==INVALID_HANDLE_VALUE) return;
  ReadFile(h,b,sizeof b-1,&n,NULL); CloseHandle(h); b[n]=0;
  lstrcpyA(p,dir); lstrcatA(p,"winhttp_proxy.log");
  g_lh=CreateFileA(p,FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
  if(g_lh==INVALID_HANDLE_VALUE) return;
  g_log=(n>=7 && CompareStringA(LOCALE_INVARIANT,NORM_IGNORECASE,b,7,"verbose",7)==CSTR_EQUAL)?2:1;
}

/* ------------------------------------------------------------------ table helpers (call with g_cs held) */
static SESS *sess_find(void *h){ int i; if(!h) return NULL; for(i=0;i<NSESS;i++) if(g_sess[i].h==h) return &g_sess[i]; return NULL; }
static CON  *con_find(void *h){ int i; if(!h) return NULL; for(i=0;i<NCON;i++) if(g_con[i].h==h) return &g_con[i]; return NULL; }
static REQ  *req_find(void *h){ int i; if(!h) return NULL; for(i=0;i<NREQ;i++) if(g_req[i].h==h) return &g_req[i]; return NULL; }
static int   res_is(void *h){ int i; if(!h) return 0; for(i=0;i<NRES;i++) if(g_res[i]==(RES*)h) return 1; return 0; }
static void  forget(void *h){ SESS *s; CON *c; REQ *r; if((s=sess_find(h))) s->h=NULL; if((c=con_find(h))) c->h=NULL; if((r=req_find(h))) r->h=NULL; }

/* ------------------------------------------------------------------ proxy resolution */
static void *psess(void){
  void *r;
  EnterCriticalSection(&g_cs);
  if(!g_psess && r_open) g_psess=r_open(L"winhttp-shim",WINHTTP_ACCESS_TYPE_NO_PROXY,NULL,NULL,0);
  r=g_psess; LeaveCriticalSection(&g_cs); return r;
}
static void copy_info(PINFO *pi, WINHTTP_PROXY_INFO *i){
  pi->type=i->dwAccessType; pi->proxy[0]=0; pi->bypass[0]=0;
  if(i->lpszProxy){ lstrcpynW(pi->proxy,i->lpszProxy,256); GlobalFree(i->lpszProxy); }
  if(i->lpszProxyBypass){ lstrcpynW(pi->bypass,i->lpszProxyBypass,256); GlobalFree(i->lpszProxyBypass); }
}
/* explicit auto-proxy options supplied by the caller (WinHttpGetProxyForUrlEx path) */
static BOOL resolve_opts(LPCWSTR url, WINHTTP_AUTOPROXY_OPTIONS *ao, PINFO *pi, DWORD *err){
  WINHTTP_PROXY_INFO info; void *ps=psess();
  ZeroMemory(&info,sizeof info);
  if(!ps || !r_gpfu){ *err=ERROR_NOT_ENOUGH_MEMORY; return FALSE; }
  if(!r_gpfu(ps,url,ao,&info)){ *err=GetLastError(); return FALSE; }
  copy_info(pi,&info); return TRUE;
}
/* what WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY does: per-user IE settings (WPAD / PAC / static), fallback direct */
static void resolve_auto(LPCWSTR url, PINFO *pi){
  WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie; WINHTTP_AUTOPROXY_OPTIONS ao; WINHTTP_PROXY_INFO info; BOOL ok=FALSE; void *ps=psess();
  ZeroMemory(&ie,sizeof ie); ZeroMemory(&ao,sizeof ao); ZeroMemory(&info,sizeof info);
  pi->type=WINHTTP_ACCESS_TYPE_NO_PROXY; pi->proxy[0]=0; pi->bypass[0]=0;
  if(!r_ieconf || !r_ieconf(&ie)) ZeroMemory(&ie,sizeof ie);
  if(ps && r_gpfu && (ie.fAutoDetect || ie.lpszAutoConfigUrl)){
    if(ie.fAutoDetect){ ao.dwFlags|=WINHTTP_AUTOPROXY_AUTO_DETECT; ao.dwAutoDetectFlags=WINHTTP_AUTO_DETECT_TYPE_DHCP|WINHTTP_AUTO_DETECT_TYPE_DNS_A; }
    if(ie.lpszAutoConfigUrl){ ao.dwFlags|=WINHTTP_AUTOPROXY_CONFIG_URL; ao.lpszAutoConfigUrl=ie.lpszAutoConfigUrl; }
    ao.fAutoLogonIfChallenged=TRUE;
    if(r_gpfu(ps,url,&ao,&info)){ copy_info(pi,&info); ok=TRUE; }
  }
  if(!ok && ie.lpszProxy && ie.lpszProxy[0]){
    pi->type=WINHTTP_ACCESS_TYPE_NAMED_PROXY; lstrcpynW(pi->proxy,ie.lpszProxy,256);
    if(ie.lpszProxyBypass) lstrcpynW(pi->bypass,ie.lpszProxyBypass,256);
  }
  if(ie.lpszAutoConfigUrl) GlobalFree(ie.lpszAutoConfigUrl);
  if(ie.lpszProxy) GlobalFree(ie.lpszProxy);
  if(ie.lpszProxyBypass) GlobalFree(ie.lpszProxyBypass);
}
static void resolve_cached(LPCWSTR key, LPCWSTR url, PINFO *pi){
  int i; DWORD now=GetTickCount();
  EnterCriticalSection(&g_cs);
  for(i=0;i<NPC;i++) if(g_pc[i].valid && now-g_pc[i].tick<PC_TTL_MS && !lstrcmpiW(g_pc[i].key,key)){
    pi->type=g_pc[i].type; lstrcpyW(pi->proxy,g_pc[i].proxy); lstrcpyW(pi->bypass,g_pc[i].bypass);
    LeaveCriticalSection(&g_cs); return;
  }
  LeaveCriticalSection(&g_cs);
  resolve_auto(url,pi);
  EnterCriticalSection(&g_cs);
  i=g_pci++%NPC; lstrcpynW(g_pc[i].key,key,200); g_pc[i].tick=now; g_pc[i].type=pi->type;
  lstrcpyW(g_pc[i].proxy,pi->proxy); lstrcpyW(g_pc[i].bypass,pi->bypass); g_pc[i].valid=1;
  LeaveCriticalSection(&g_cs);
}
/* called from SendRequest for sessions opened with access type 4 */
static void apply_auto_proxy(void *h, WORD port, DWORD flags, const WCHAR *host, const WCHAR *path){
  WCHAR url[700], key[200]; WINHTTP_PROXY_INFO pi2; PINFO pi; int secure=(flags&WINHTTP_FLAG_SECURE)!=0; WORD defp=secure?443:80;
  LPCWSTR sch=secure?L"https":L"http";
  if(port && port!=defp) wsprintfW(key,L"%s://%s:%u",sch,host,(unsigned)port); else wsprintfW(key,L"%s://%s",sch,host);
  wsprintfW(url,L"%s%s%s",key,(path[0]=='/'||!path[0])?L"":L"/",path);
  resolve_cached(key,url,&pi);
  pi2.dwAccessType=pi.type; pi2.lpszProxy=pi.proxy[0]?pi.proxy:NULL; pi2.lpszProxyBypass=pi.bypass[0]?pi.bypass:NULL;
  if(pi.type!=WINHTTP_ACCESS_TYPE_NAMED_PROXY){ pi2.dwAccessType=WINHTTP_ACCESS_TYPE_NO_PROXY; pi2.lpszProxy=NULL; pi2.lpszProxyBypass=NULL; }
  if(!r_setopt(h,OPT_PROXY,&pi2,sizeof pi2)){ DWORD e=GetLastError(); L("auto-proxy SetOption failed err %lu",e); SetLastError(e); }
  else if(g_log>=2){ char k[200], p[260]; w2a(key,-1,k,sizeof k); w2a(pi.proxy,-1,p,sizeof p); L("auto-proxy %s -> type %lu %s",k,pi.type,p); }
}

/* ------------------------------------------------------------------ WinHttpOpen / session options */
void* WINAPI My_WinHttpOpen(LPCWSTR agent, DWORD type, LPCWSTR proxy, LPCWSTR bypass, DWORD flags){
  int autop=0; void *h;
  if(type==4 /* WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY */){ autop=1; type=WINHTTP_ACCESS_TYPE_DEFAULT_PROXY; }
  h=r_open(agent,type,proxy,bypass,flags);
  if(h){
    SESS *s; EnterCriticalSection(&g_cs);
    forget(h); s=&g_sess[g_si++%NSESS]; ZeroMemory(s,sizeof *s); s->h=h; s->autop=autop; s->async=(flags&WINHTTP_FLAG_ASYNC)!=0;
    LeaveCriticalSection(&g_cs);
    if(autop) L("WinHttpOpen: access type 4 handled by shim (per-request auto proxy)");
  } else { DWORD e=GetLastError(); L("WinHttpOpen failed err %lu",e); SetLastError(e); }
  return h;
}
BOOL WINAPI My_WinHttpSetOption(void *h, DWORD opt, LPVOID buf, DWORD len){
  BOOL ok; DWORD err, tmp;
  switch(opt){
  case OPT_SECURE_PROTOCOLS:
    if(buf && len==4){ tmp=*(DWORD*)buf & SSL_MASK_WIN7; if(!tmp) tmp=0xA80;
      if(tmp!=*(DWORD*)buf){ L("SECURE_PROTOCOLS %08lx -> %08lx",*(DWORD*)buf,tmp); }
      buf=&tmp; }
    break;
  case OPT_ENABLE_HTTP_PROTO: case OPT_WS_CLOSE_TIMEOUT: case OPT_WS_KEEPALIVE: case OPT_WS_RECV_BUFSIZE: case OPT_WS_SEND_BUFSIZE:
    L("SetOption %lu ignored (Win10-only, harmless)",opt); return TRUE;
  case OPT_PROXY: {
    SESS *s; REQ *q; EnterCriticalSection(&g_cs);
    if((q=req_find(h))) q->proxy_done=1; else if((s=sess_find(h))) s->autop=0;
    LeaveCriticalSection(&g_cs); break; }
  }
  ok=r_setopt(h,opt,buf,len); err=GetLastError();
  if(!ok){ L("SetOption %lu failed err %lu",opt,err); SetLastError(err); }
  return ok;
}
BOOL WINAPI My_WinHttpQueryOption(void *h, DWORD opt, LPVOID buf, LPDWORD len){
  if(opt==OPT_HTTP_PROTO_USED){
    if(!len){ SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if(!buf || *len<4){ *len=4; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    *(DWORD*)buf=0; *len=4; return TRUE;   /* 0 = HTTP/1.1 */
  }
  return r_qopt(h,opt,buf,len);
}
WINHTTP_STATUS_CALLBACK WINAPI My_WinHttpSetStatusCallback(void *h, WINHTTP_STATUS_CALLBACK cb, DWORD flags, DWORD_PTR res){
  WINHTTP_STATUS_CALLBACK prev=NULL; RES *r=NULL; SESS *s; int mine=0;
  EnterCriticalSection(&g_cs);
  if(res_is(h)){ r=(RES*)h; prev=r->cb; r->cb=cb; r->cbflags=flags; mine=1; }
  else if((s=sess_find(h))){ s->cb=cb; s->cbflags=flags; }
  LeaveCriticalSection(&g_cs);
  if(mine) return prev;
  return r_setcb(h,cb,flags,res);
}
static void res_release(RES *r);
BOOL WINAPI My_WinHttpCloseHandle(void *h){
  RES *r=NULL; int i; BOOL ok; DWORD err;
  EnterCriticalSection(&g_cs);
  for(i=0;i<NRES;i++) if(g_res[i]==(RES*)h && h){ r=g_res[i]; g_res[i]=NULL; break; }
  LeaveCriticalSection(&g_cs);
  if(r){
    res_release(r);
    return TRUE;
  }
  ok=r_close(h); err=GetLastError();
  EnterCriticalSection(&g_cs); forget(h); LeaveCriticalSection(&g_cs);
  SetLastError(err); return ok;
}

/* ------------------------------------------------------------------ connect / request plumbing */
void* WINAPI My_WinHttpConnect(void *s, LPCWSTR server, WORD port, DWORD res){
  void *h=r_conn(s,server,port,res); DWORD err=GetLastError();
  if(h){
    CON *c; EnterCriticalSection(&g_cs);
    forget(h); c=&g_con[g_ci++%NCON]; ZeroMemory(c,sizeof *c); c->h=h; c->sess=s; c->port=port; lstrcpynW(c->host,server?server:L"",128);
    LeaveCriticalSection(&g_cs);
  } else L("Connect failed err %lu",err);
  SetLastError(err); return h;
}
void* WINAPI My_WinHttpOpenRequest(void *hc, LPCWSTR verb, LPCWSTR obj, LPCWSTR ver, LPCWSTR ref, LPCWSTR *acc, DWORD fl){
  void *h=r_oreq(hc,verb,obj,ver,ref,acc,fl); DWORD err=GetLastError();
  if(h){
    REQ *q; CON *c; EnterCriticalSection(&g_cs);
    forget(h); q=&g_req[g_ri++%NREQ]; ZeroMemory(q,sizeof *q); q->h=h; q->flags=fl;
    if(verb){ int i; for(i=0;i<(int)sizeof q->verb-1 && verb[i];i++) q->verb[i]=(char)verb[i]; } else lstrcpyA(q->verb,"GET");
    lstrcpynW(q->path,obj?obj:L"",400); q->host[0]='?'; q->host[1]=0;
    if((c=con_find(hc))){ q->sess=c->sess; q->port=c->port; lstrcpynW(q->host,c->host,128); }
    LeaveCriticalSection(&g_cs);
  } else L("OpenRequest failed err %lu",err);
  SetLastError(err); return h;
}
BOOL WINAPI My_WinHttpAddRequestHeaders(void *h, LPCWSTR hd, DWORD hl, DWORD mod){
  if(g_log>=2 && hd){ char b[420]; hdr2a(hd,hl,b,sizeof b); L("  ADDHDR %s",b); }
  return r_addh(h,hd,hl,mod);
}
BOOL WINAPI My_WinHttpSendRequest(void *h, LPCWSTR hd, DWORD hl, LPVOID o, DWORD ol, DWORD tl, DWORD_PTR ctx){
  REQ q; int have=0, autop=0; SESS *s; BOOL ok; DWORD err; char b[460];
  EnterCriticalSection(&g_cs);
  { REQ *p=req_find(h); if(p){ q=*p; have=1; if((s=sess_find(p->sess)) && s->autop && !p->proxy_done){ autop=1; p->proxy_done=1; } } }
  LeaveCriticalSection(&g_cs);
  if(have && autop) apply_auto_proxy(h,q.port,q.flags,q.host,q.path);
  if(have && g_log){
    req_desc(&q,b,sizeof b); L("SEND %s",b);
    if(g_log>=2){
      if(hd && hl){ char hb[420]; hdr2a(hd,hl,hb,sizeof hb); L("  HDR %s",hb); }
      if(o && ol){ bytes2a(o,ol,b,400); L("  BODY len=%lu %s",ol,b); hex24(o,ol,b); L("  BODYHEX %s",b); }
    }
  }
  ok=r_send(h,hd,hl,o,ol,tl,ctx); err=GetLastError();
  if(!ok) L("SendRequest failed err %lu",err);
  SetLastError(err); return ok;
}
BOOL WINAPI My_WinHttpWriteData(void *h, LPCVOID b, DWORD n, LPDWORD w){
  if(g_log>=2 && b && n){ char s[460]; bytes2a(b,n,s,400); L("  WRITE len=%lu %s",n,s); }
  return r_write(h,b,n,w);
}
BOOL WINAPI My_WinHttpReceiveResponse(void *h, LPVOID res){
  BOOL ok=r_recv(h,res); DWORD err=GetLastError(), st=0, sz=4; REQ q; int have=0; char b[460]; WCHAR hb[700]; DWORD hs;
  if(g_log){ EnterCriticalSection(&g_cs); { REQ *p=req_find(h); if(p){ q=*p; have=1; } } LeaveCriticalSection(&g_cs); }
  if(!ok){ L("ReceiveResponse failed err %lu",err); }
  else if(g_log && r_qh(h,19|0x20000000,NULL,&st,&sz,NULL)){
    if(have){ req_desc(&q,b,sizeof b); L("HTTP %lu %s",st,b); } else L("HTTP %lu ?",st);
    if(st<200 || st>=300){
      EnterCriticalSection(&g_cs); { REQ *p=req_find(h); if(p) p->bad=1; } LeaveCriticalSection(&g_cs);
      if(g_log>=2){ hs=sizeof hb-2; if(r_qh(h,22,NULL,hb,&hs,NULL)){ w2a(hb,(int)(hs/2),b,sizeof b); redact(b,sizeof b); L("  RESPHDR %s",b); } }
    }
  }
  SetLastError(err); return ok;
}
BOOL WINAPI My_WinHttpReadData(void *h, LPVOID buf, DWORD n, LPDWORD got){
  BOOL ok=r_read(h,buf,n,got); DWORD err=GetLastError();
  if(!ok) L("ReadData failed err %lu",err);
  else if(g_log>=2 && got && *got){
    int dump=0; EnterCriticalSection(&g_cs); { REQ *p=req_find(h); if(p && p->bad && !p->dumped){ p->dumped=1; dump=1; } } LeaveCriticalSection(&g_cs);
    if(dump){ char b[460]; bytes2a(buf,*got,b,400); L("  RESPBODY len=%lu %s",*got,b); }
  }
  SetLastError(err); return ok;
}

/* ------------------------------------------------------------------ Win8+/10 exports */
DWORD WINAPI My_WinHttpReadDataEx(void *h, LPVOID buf, DWORD n, LPDWORD got, ULONGLONG flags, DWORD cbProp, PVOID prop){
  int async=0; SESS *s; DWORD total=0, g;
  (void)cbProp; (void)prop;
  if(flags & ~1ULL) return ERROR_INVALID_PARAMETER;          /* only WINHTTP_READ_DATA_EX_FLAG_FILL_BUFFER (1) */
  EnterCriticalSection(&g_cs); { REQ *q=req_find(h); if(q && (s=sess_find(q->sess))) async=s->async; } LeaveCriticalSection(&g_cs);
  if((flags&1) && !async){
    while(total<n){
      g=0; if(!My_WinHttpReadData(h,(BYTE*)buf+total,n-total,&g)) return GetLastError();
      if(!g){ break; }
      total+=g;
    }
    if(got){ *got=total; }
    return ERROR_SUCCESS;
  }
  if(!My_WinHttpReadData(h,buf,n,got)) return GetLastError();   /* async: completion via status callback, FILL_BUFFER not emulated */
  return ERROR_SUCCESS;
}

static void *heap_alloc(SIZE_T n){ return HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,n); }
static void res_free_result(PR_RESULT *r){
  DWORD i; if(!r) return;
  for(i=0;i<r->cEntries;i++) if(r->pEntries[i].pwszProxy) HeapFree(GetProcessHeap(),0,r->pEntries[i].pwszProxy);
  if(r->pEntries) HeapFree(GetProcessHeap(),0,r->pEntries);
  r->cEntries=0; r->pEntries=NULL;
}
static void res_release(RES *r){ if(InterlockedDecrement(&r->ref)==0){ res_free_result(&r->result); HeapFree(GetProcessHeap(),0,r); } }
static WCHAR lowc(WCHAR c){ return (c>='A'&&c<='Z')?(WCHAR)(c+32):c; }
static int starts(const WCHAR *s, const WCHAR *p){ while(*p){ if(lowc(*s)!=*p) return 0; s++; p++; } return 1; }
/* "p1:80;p2" / "http=a:1;https=b:2" / "socks=c:3" / "http://d:4" -> entries for the URL's scheme */
static void build_result(const PINFO *pi, LPCWSTR url, PR_RESULT *out){
  PR_ENTRY *e=(PR_ENTRY*)heap_alloc(8*sizeof(PR_ENTRY)); int n=0; int secure=starts(url,L"https");
  if(pi->type==WINHTTP_ACCESS_TYPE_NAMED_PROXY && pi->proxy[0]){
    const WCHAR *p=pi->proxy;
    while(*p && n<8){
      WCHAR tok[300]; int tl=0, i, scheme=1, apply=1; const WCHAR *v, *eq; WCHAR host[260]; int hl=0; WORD port=0;
      while(*p==L';'||*p==L' ') p++;
      if(!*p) break;
      while(*p && *p!=L';' && *p!=L' ' && tl<299) tok[tl++]=*p++;
      tok[tl]=0; v=tok; eq=NULL;
      for(i=0;i<tl;i++){ if(tok[i]==L'='){ eq=&tok[i]; break; } if(tok[i]==L':'&&tok[i+1]==L'/') break; }
      if(eq){
        if(starts(tok,L"https=")){ apply=secure; scheme=1; } else if(starts(tok,L"http=")){ apply=!secure; scheme=1; }
        else if(starts(tok,L"socks=")){ apply=1; scheme=4; } else apply=0;
        v=eq+1;
      }
      if(!apply) continue;
      if(starts(v,L"https://")){ scheme=2; v+=8; } else if(starts(v,L"http://")){ scheme=1; v+=7; } else if(starts(v,L"socks://")){ scheme=4; v+=8; }
      if(*v==L'['){ v++; while(*v && *v!=L']' && hl<259) host[hl++]=*v++; if(*v==L']') v++; }
      else { const WCHAR *c=v, *last=NULL; while(*c && *c!=L'/'){ if(*c==L':') last=c; c++; }
             { const WCHAR *end=last?last:c; while(v<end && hl<259) host[hl++]=*v++; } v=last?last:c; }
      host[hl]=0;
      if(*v==L':'){ v++; while(*v>=L'0'&&*v<=L'9'){ port=(WORD)(port*10+(*v-L'0')); v++; } }
      if(!port) port=(scheme==2)?443:(scheme==4)?1080:80;
      e[n].fProxy=TRUE; e[n].fBypass=FALSE; e[n].ProxyScheme=scheme; e[n].ProxyPort=port;
      e[n].pwszProxy=(PWSTR)heap_alloc((hl+1)*sizeof(WCHAR)); lstrcpyW(e[n].pwszProxy,host); n++;
    }
  }
  if(n==0){ e[0].fProxy=FALSE; e[0].fBypass=FALSE; n=1; }
  out->cEntries=n; out->pEntries=e;
}
typedef struct { RES *r; WCHAR url[1024]; WINHTTP_AUTOPROXY_OPTIONS ao; WCHAR cfg[512]; DWORD_PTR ctx; } JOB;
static DWORD WINAPI job_proc(LPVOID p){
  JOB *j=(JOB*)p; PINFO pi; DWORD err=0; PR_RESULT rr; WINHTTP_STATUS_CALLBACK cb; DWORD cbf;
  ZeroMemory(&rr,sizeof rr); ZeroMemory(&pi,sizeof pi);
  if(resolve_opts(j->url,&j->ao,&pi,&err)) build_result(&pi,j->url,&rr);
  EnterCriticalSection(&g_cs);
  res_free_result(&j->r->result); j->r->result=rr; j->r->err=err; j->r->have=1; cb=j->r->cb; cbf=j->r->cbflags;
  LeaveCriticalSection(&g_cs);
  if(cb && (cbf & CB_GETPROXYFORURL_COMPLETE)) cb(j->r,j->ctx,CB_GETPROXYFORURL_COMPLETE,NULL,0);
  res_release(j->r); HeapFree(GetProcessHeap(),0,j);
  return 0;
}
DWORD WINAPI My_WinHttpCreateProxyResolver(void *hSession, void **phResolver){
  RES *r; int i, slot=-1; SESS *s;
  if(!phResolver) return ERROR_INVALID_PARAMETER;
  r=(RES*)heap_alloc(sizeof *r); if(!r) return ERROR_NOT_ENOUGH_MEMORY;
  r->ref=1; r->sess=hSession;
  EnterCriticalSection(&g_cs);
  if((s=sess_find(hSession))){ r->cb=s->cb; r->cbflags=s->cbflags; }
  for(i=0;i<NRES;i++) if(!g_res[i]){ slot=i; break; }
  if(slot>=0) g_res[slot]=r;
  LeaveCriticalSection(&g_cs);
  if(slot<0){ HeapFree(GetProcessHeap(),0,r); return ERROR_NOT_ENOUGH_MEMORY; }
  *phResolver=r; return ERROR_SUCCESS;
}
static DWORD start_job(void *hRes, LPCWSTR url, WINHTTP_AUTOPROXY_OPTIONS *ao, DWORD_PTR ctx){
  JOB *j; RES *r; int ok;
  if(!url || !ao) return ERROR_INVALID_PARAMETER;
  EnterCriticalSection(&g_cs); ok=res_is(hRes); r=(RES*)hRes; if(ok) InterlockedIncrement(&r->ref); LeaveCriticalSection(&g_cs);
  if(!ok) return ERR_INCORRECT_HANDLE_TYPE;
  j=(JOB*)heap_alloc(sizeof *j); if(!j){ res_release(r); return ERROR_NOT_ENOUGH_MEMORY; }
  j->r=r; lstrcpynW(j->url,url,1024); j->ao=*ao; j->ctx=ctx;
  if(ao->lpszAutoConfigUrl){ lstrcpynW(j->cfg,ao->lpszAutoConfigUrl,512); j->ao.lpszAutoConfigUrl=j->cfg; }
  if(!QueueUserWorkItem(job_proc,j,WT_EXECUTEDEFAULT)){ DWORD e=GetLastError(); res_release(r); HeapFree(GetProcessHeap(),0,j); return e; }
  return ERROR_IO_PENDING;
}
DWORD WINAPI My_WinHttpGetProxyForUrlEx(void *hRes, LPCWSTR url, WINHTTP_AUTOPROXY_OPTIONS *ao, DWORD_PTR ctx){ return start_job(hRes,url,ao,ctx); }
DWORD WINAPI My_WinHttpGetProxyForUrlEx2(void *hRes, LPCWSTR url, WINHTTP_AUTOPROXY_OPTIONS *ao, DWORD cbIf, BYTE *pIf, DWORD_PTR ctx){
  (void)cbIf; (void)pIf; return start_job(hRes,url,ao,ctx);
}
DWORD WINAPI My_WinHttpGetProxyResult(void *hRes, PR_RESULT *out){
  RES *r; DWORD err=0; DWORD i;
  if(!out) return ERROR_INVALID_PARAMETER;
  EnterCriticalSection(&g_cs);
  if(!res_is(hRes)){ LeaveCriticalSection(&g_cs); return ERR_INCORRECT_HANDLE_TYPE; }
  r=(RES*)hRes;
  if(!r->have){ LeaveCriticalSection(&g_cs); return ERROR_INVALID_OPERATION; }
  if(r->err){ err=r->err; LeaveCriticalSection(&g_cs); return err; }
  out->cEntries=r->result.cEntries; out->pEntries=(PR_ENTRY*)heap_alloc(r->result.cEntries*sizeof(PR_ENTRY));
  for(i=0;i<r->result.cEntries;i++){
    out->pEntries[i]=r->result.pEntries[i];
    if(r->result.pEntries[i].pwszProxy){ int l=lstrlenW(r->result.pEntries[i].pwszProxy);
      out->pEntries[i].pwszProxy=(PWSTR)heap_alloc((l+1)*sizeof(WCHAR)); lstrcpyW(out->pEntries[i].pwszProxy,r->result.pEntries[i].pwszProxy); }
  }
  LeaveCriticalSection(&g_cs); return ERROR_SUCCESS;
}
void WINAPI My_WinHttpFreeProxyResult(PR_RESULT *r){ res_free_result(r); }

/* WebSocket API: not available on Win7's WinHTTP; stubs let importing programs load and fail gracefully */
void* WINAPI My_WinHttpWebSocketCompleteUpgrade(void *h, DWORD_PTR ctx){ (void)h; (void)ctx; SetLastError(ERROR_NOT_SUPPORTED); return NULL; }
DWORD WINAPI My_WinHttpWebSocketSend(void *h, int t, PVOID b, DWORD n){ (void)h; (void)t; (void)b; (void)n; return ERROR_NOT_SUPPORTED; }
DWORD WINAPI My_WinHttpWebSocketReceive(void *h, PVOID b, DWORD n, DWORD *rd, int *t){ (void)h; (void)b; (void)n; (void)rd; (void)t; return ERROR_NOT_SUPPORTED; }
DWORD WINAPI My_WinHttpWebSocketClose(void *h, USHORT s, PVOID r, DWORD n){ (void)h; (void)s; (void)r; (void)n; return ERROR_NOT_SUPPORTED; }
DWORD WINAPI My_WinHttpWebSocketShutdown(void *h, USHORT s, PVOID r, DWORD n){ (void)h; (void)s; (void)r; (void)n; return ERROR_NOT_SUPPORTED; }
DWORD WINAPI My_WinHttpWebSocketQueryCloseStatus(void *h, USHORT *s, PVOID r, DWORD n, DWORD *a){ (void)h; (void)s; (void)r; (void)n; (void)a; return ERROR_NOT_SUPPORTED; }

/* ------------------------------------------------------------------ DllMain */
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r){
  (void)r;
  if(reason==DLL_PROCESS_ATTACH){
    char sys[MAX_PATH]; int i; g_self=(HMODULE)h; DisableThreadLibraryCalls(h);
    InitializeCriticalSection(&g_cs); InitializeCriticalSection(&g_lcs);
    GetSystemDirectoryA(sys,MAX_PATH); lstrcatA(sys,"\\winhttp.dll");
    g_real=LoadLibraryA(sys); if(!g_real) return FALSE;
    for(i=0;i<16;i++) g_p[i]=GetProcAddress(g_real,g_names[i]);
    r_open=(PFN_OPEN)GetProcAddress(g_real,"WinHttpOpen");        r_close=(PFN_CLOSE)GetProcAddress(g_real,"WinHttpCloseHandle");
    r_setopt=(PFN_SETOPT)GetProcAddress(g_real,"WinHttpSetOption"); r_qopt=(PFN_QOPT)GetProcAddress(g_real,"WinHttpQueryOption");
    r_conn=(PFN_CONN)GetProcAddress(g_real,"WinHttpConnect");     r_oreq=(PFN_OREQ)GetProcAddress(g_real,"WinHttpOpenRequest");
    r_send=(PFN_SEND)GetProcAddress(g_real,"WinHttpSendRequest"); r_recv=(PFN_RECV)GetProcAddress(g_real,"WinHttpReceiveResponse");
    r_read=(PFN_READ)GetProcAddress(g_real,"WinHttpReadData");    r_write=(PFN_WRITE)GetProcAddress(g_real,"WinHttpWriteData");
    r_qh=(PFN_QH)GetProcAddress(g_real,"WinHttpQueryHeaders");    r_addh=(PFN_ADDH)GetProcAddress(g_real,"WinHttpAddRequestHeaders");
    r_setcb=(PFN_SETCB)GetProcAddress(g_real,"WinHttpSetStatusCallback");
    r_gpfu=(PFN_GPFU)GetProcAddress(g_real,"WinHttpGetProxyForUrl");
    r_ieconf=(PFN_IECONF)GetProcAddress(g_real,"WinHttpGetIEProxyConfigForCurrentUser");
    init_log();
    L("winhttp shim loaded in pid %lu, log level %d",GetCurrentProcessId(),g_log);
  }
  return TRUE;
}

/* ------------------------------------------------------------------ pass-through stubs (generated) */
#ifdef _WIN64
#define STUB(n,i) __asm__(".globl " #n "_stub\n" #n "_stub:\n jmp *g_p+" #i "*8(%rip)");
#else
#define STUB(n,i) __asm__(".globl _" #n "_stub\n_" #n "_stub:\n jmp *_g_p+" #i "*4");
#endif
STUB(WinHttpCreateUrl,0)
STUB(WinHttpCrackUrl,1)
STUB(WinHttpQueryHeaders,2)
STUB(WinHttpGetProxyForUrl,3)
STUB(WinHttpSetTimeouts,4)
STUB(WinHttpGetDefaultProxyConfiguration,5)
STUB(WinHttpGetIEProxyConfigForCurrentUser,6)
STUB(WinHttpDetectAutoProxyConfigUrl,7)
STUB(WinHttpQueryDataAvailable,8)
STUB(WinHttpAutoProxySvcMain,9)
STUB(WinHttpTimeFromSystemTime,10)
STUB(WinHttpTimeToSystemTime,11)
STUB(WinHttpCheckPlatform,12)
STUB(WinHttpSetDefaultProxyConfiguration,13)
STUB(WinHttpQueryAuthSchemes,14)
STUB(WinHttpSetCredentials,15)
