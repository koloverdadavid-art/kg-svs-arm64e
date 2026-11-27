#import <Foundation/Foundation.h>
#import <WebKit/WebKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <CoreGraphics/CoreGraphics.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

static NSString *g_js = nil;

// ── WebView request capture (SFSafariViewController login) ──────────────────
// SFSafariViewController runs in com.apple.SafariViewService, so the app's
// NSURLSession hooks never see the login POST.  The 2e script is already
// injected there; this handler receives fetch/XHR/form payloads from that JS.
static id g_cap_handler = nil;

@interface KGWebCapture : NSObject <WKScriptMessageHandler>
@end
@implementation KGWebCapture
- (void)userContentController:(WKUserContentController *)ucc
          didReceiveScriptMessage:(WKScriptMessage *)message {
    @try {
        NSString *body = [message.body isKindOfClass:[NSString class]] ? message.body : [message.body description];
        if (!body.length) return;
        NSURL *grp = [[NSFileManager defaultManager]
                      containerURLForSecurityApplicationGroupIdentifier:@"group.com.apple.safari"];
        NSString *dir = grp ? [[grp URLByAppendingPathComponent:@"klazsvc"] path] : NSTemporaryDirectory();
        [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                  withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *p = [dir stringByAppendingPathComponent:@"webcap.log"];
        FILE *f = fopen(p.UTF8String, "a");
        if (f) { fprintf(f, "%s\n", body.UTF8String ?: ""); fclose(f); }
    } @catch (__unused id e) {}
}
@end

static NSString *buildCaptureJS(void) {
    return @"(function(){if(window.__kgcap_installed)return;window.__kgcap_installed=true;"
    "function B(b){try{if(!b)return '';if(typeof b==='string')return b;"
    "if(window.URLSearchParams&&b instanceof URLSearchParams)return b.toString();"
    "if(window.FormData&&b instanceof FormData){var o={};b.forEach(function(v,k){o[k]=String(v).slice(0,5000);});return JSON.stringify(o);}"
    "return String(b);}catch(e){return '';}}"
    "function S(k,u,m,b){try{window.webkit.messageHandlers.kgcap.postMessage(JSON.stringify({k:k,u:String(u||''),m:String(m||''),b:B(b).slice(0,20000),t:Date.now()}));}catch(e){}}"
    "try{var f=window.fetch;if(f){window.fetch=function(i,o){try{var u=(typeof i==='string')?i:((i&&i.url)||'');var m=(o&&o.method)||((i&&i.method)||'GET');var b=(o&&o.body)||'';S('fetch',u,m,b);}catch(e){}return f.apply(this,arguments);};}}catch(e){}"
    "try{var x=XMLHttpRequest.prototype.open,s=XMLHttpRequest.prototype.send;"
    "XMLHttpRequest.prototype.open=function(m,u){this.__kgm=m;this.__kgu=u;return x.apply(this,arguments);};"
    "XMLHttpRequest.prototype.send=function(b){try{S('xhr',this.__kgu,this.__kgm,b);}catch(e){}return s.apply(this,arguments);};}catch(e){}"
    "try{document.addEventListener('submit',function(e){try{var f=e.target;var o={};if(window.FormData){var d=new FormData(f);d.forEach(function(v,k){o[k]=String(v).slice(0,5000);});}S('form',location.href,(f.method||'POST'),JSON.stringify(o));}catch(e){}},true);}catch(e){}"
    "})();";
}

// Persona screen (points) + scale, read from the same file klaz_persona.m consumes, so the
// web-context fingerprint (screen/devicePixelRatio) matches the native-spoofed persona and does
// NOT create a native↔web mismatch. Fallback = real iPhone 11 Pro (375x812@3) if unreadable.
static int    g_sw = 375, g_sh = 812;
static double g_dpr = 3.0;
// 1 = seed взят из per-account config.txt (group.com.apple.safari).
static int    g_seed_cfg = 0;
// 12.11 Канвас-seed per акк (wipe пишет seed=<rand> в config.txt). Детерминирует edge-only шум:
// канвас уникален на акк (анти-склейка) но стабилен внутри акка (не tamper). Дефолт — не-ноль.
static unsigned long g_seed = 0x5bd1e995UL;

// SafariViewService sandbox blocks /var/jb/tmp; it IS entitled to the Safari App Group, so a tiny
// config file in group.com.apple.safari (written by our root helper per reg) is the runtime channel.
static void load_persona_screen(void) {
    @try {
        NSURL *grp = [[NSFileManager defaultManager]
            containerURLForSecurityApplicationGroupIdentifier:@"group.com.apple.safari"];
        int grp_ok = (grp != nil), read_ok = 0;
        NSString *cfg = grp ? [grp URLByAppendingPathComponent:@"klazsvc/config.txt"].path : nil;
        if (cfg) {
            NSString *txt = [NSString stringWithContentsOfFile:cfg encoding:NSUTF8StringEncoding error:nil];
            if (txt.length) {
                read_ok = 1;
                for (NSString *ln in [txt componentsSeparatedByString:@"\n"]) {
                    NSRange eq = [ln rangeOfString:@"="]; if (eq.location == NSNotFound) continue;
                    NSString *k = [ln substringToIndex:eq.location];
                    NSString *v = [ln substringFromIndex:eq.location + 1];
                    if      ([k isEqualToString:@"screen_w"]) { int x = v.intValue; if (x > 0) g_sw = x; }
                    else if ([k isEqualToString:@"screen_h"]) { int x = v.intValue; if (x > 0) g_sh = x; }
                    else if ([k isEqualToString:@"scale"])    { double d = v.doubleValue; if (d > 0) g_dpr = d; }
                    else if ([k isEqualToString:@"seed"])     { unsigned long long s = strtoull(v.UTF8String, NULL, 10); if (s) { g_seed = (unsigned long)(s & 0xFFFFFFFFULL); g_seed_cfg = 1; } }
                }
            }
        }
        if (grp) {
            NSString *mk = [grp URLByAppendingPathComponent:@"klazsvc/marker.txt"].path;
            [[NSFileManager defaultManager] createDirectoryAtPath:[mk stringByDeletingLastPathComponent]
                                      withIntermediateDirectories:YES attributes:nil error:nil];
            NSString *m = [NSString stringWithFormat:@"ver=2e grp_ok=%d read_ok=%d cfg_seed=%d sw=%d sh=%d dpr=%.1f seed=%lu proc=%@\n",
                           grp_ok, read_ok, g_seed_cfg, g_sw, g_sh, g_dpr, (unsigned long)g_seed, [[NSBundle mainBundle] bundleIdentifier] ?: @"?"];
            [m writeToFile:mk atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
    } @catch (__unused id e) {}
}

static NSString *buildJS(void) {
    NSString *seedStr = [NSString stringWithFormat:@"%lu", (unsigned long)(g_seed & 0xFFFFFFFFUL)];
    NSString *sw = [NSString stringWithFormat:@"%d", g_sw];
    NSString *sh = [NSString stringWithFormat:@"%d", g_sh];
    NSString *dpr = [NSString stringWithFormat:@"%.1f", g_dpr];
    // 2e: на web-страницах Kleinanzeigen оставляем ТОЛЬКО per-account canvas/WebGL.
    // Убраны все очевидные tamper-следы, которые были в 2a/старом SVS-дюйме:
    //   - Function.prototype.toString override;
    //   - Navigator/Screen/UA/language/Intl/hardwareConcurrency getters;
    //   - AudioBuffer/AudioContext.
    // Canvas-шум работает по краям (edge-only, T=10), поэтому картинка визуально
    // не меняется, но хэш уникален на аккаунт и стабилен внутри аккаунта.
    NSString *tpl =
    @"(function(){"
     "'use strict';"
     "if(window.__kg_wkus_installed)return;"
     "window.__kg_wkus_installed=true;""try{""function sg(v){var f=function(){return v;};""try{Object.defineProperty(f,'toString',{value:function(){return 'function () { [native code] }';},writable:false,configurable:false});}catch(e){}""return f;}""try{Object.defineProperty(Screen.prototype,'width',{get:sg(__SW__),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(Screen.prototype,'height',{get:sg(__SH__),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(Screen.prototype,'availWidth',{get:sg(__SW__),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(Screen.prototype,'availHeight',{get:sg(__SH__),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(Screen.prototype,'colorDepth',{get:sg(24),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(Screen.prototype,'pixelDepth',{get:sg(24),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(window,'devicePixelRatio',{get:sg(__DPR__),configurable:true,enumerable:true});}catch(e){}""}catch(e){}"
     "var S=__SEED__>>>0;if(!S)return;"
     "function rng(s){s=s>>>0;return function(){s=(s+0x6D2B79F5)>>>0;var t=Math.imul(s^(s>>>15),1|s);"
     "t=(t+Math.imul(t^(t>>>7),61|t))^t;return(((t^(t>>>14))>>>0)/4294967296);};}"
     "function patchRealm(w){"
     "try{if(!w||w.__kgp)return;w.__kgp=1;}catch(e){return;}"
     "var _edge=function(d,wd,ht){var R=rng(S),T=10;for(var y=0;y<ht;y++){for(var x=0;x<wd;x++){var i=(y*wd+x)<<2,E=0;"
     "if(x+1<wd){var j=i+4;if(Math.abs(d[i]-d[j])+Math.abs(d[i+1]-d[j+1])+Math.abs(d[i+2]-d[j+2])>T)E=1;}"
     "if(!E&&y+1<ht){var k=i+(wd<<2);if(Math.abs(d[i]-d[k])+Math.abs(d[i+1]-d[k+1])+Math.abs(d[i+2]-d[k+2])>T)E=1;}"
     "if(E){var n=(R()*3|0)-1;d[i]=(d[i]+n)&255;d[i+1]=(d[i+1]+n)&255;d[i+2]=(d[i+2]+n)&255;}}}};"
     "var _gid=null;"
     "try{var C=w.CanvasRenderingContext2D&&w.CanvasRenderingContext2D.prototype;if(C&&C.getImageData){_gid=C.getImageData;var _ngid=function getImageData(){var r=_gid.apply(this,arguments);try{_edge(r.data,r.width,r.height);}catch(e){}return r;};C.getImageData=_ngid;}}catch(e){}"
     "try{var OC=w.OffscreenCanvasRenderingContext2D&&w.OffscreenCanvasRenderingContext2D.prototype;if(OC&&OC.getImageData){var _og=OC.getImageData;var _nog=function getImageData(){var r=_og.apply(this,arguments);try{_edge(r.data,r.width,r.height);}catch(e){}return r;};OC.getImageData=_nog;}}catch(e){}"
     "var _mkN=function(src){var wd=src.width,ht=src.height;var t=w.document.createElement('canvas');t.width=wd;t.height=ht;var tc=t.getContext('2d');tc.drawImage(src,0,0);try{var im=(_gid?_gid.apply(tc,[0,0,wd,ht]):tc.getImageData(0,0,wd,ht));_edge(im.data,wd,ht);tc.putImageData(im,0,0);}catch(e){}return t;};"
     "try{var HC=w.HTMLCanvasElement&&w.HTMLCanvasElement.prototype;if(HC&&HC.toDataURL){var _td=HC.toDataURL;var _ntd=function toDataURL(){try{if(this.width&&this.height){return _td.apply(_mkN(this),arguments);}}catch(e){}return _td.apply(this,arguments);};HC.toDataURL=_ntd;}"
     "if(HC&&HC.toBlob){var _tb=HC.toBlob;var _ntb=function toBlob(){try{if(this.width&&this.height){return _tb.apply(_mkN(this),arguments);}}catch(e){}return _tb.apply(this,arguments);};HC.toBlob=_ntb;}}catch(e){}"
     "try{function wGL(p){if(!p)return;var _rp=p.readPixels;if(!_rp)return;var _nrp=function readPixels(){var R=rng(S);var a=arguments;var r=_rp.apply(this,a);try{var px=a[6];if(px&&px.length){for(var i=0;i<px.length;i+=97){px[i]=(px[i]+((R()*3|0)-1))&255;}}}catch(e){}return r;};p.readPixels=_nrp;}"
     "wGL(w.WebGLRenderingContext&&w.WebGLRenderingContext.prototype);wGL(w.WebGL2RenderingContext&&w.WebGL2RenderingContext.prototype);}catch(e){}"
     "}"
     "patchRealm(window);"
     "try{var IF=window.HTMLIFrameElement&&HTMLIFrameElement.prototype;if(IF){"
     "var dcw=Object.getOwnPropertyDescriptor(IF,'contentWindow');if(dcw&&dcw.get){var _gw=dcw.get;var ngw=function(){var w=_gw.call(this);try{patchRealm(w);}catch(e){}return w;};Object.defineProperty(IF,'contentWindow',{configurable:true,enumerable:dcw.enumerable,get:ngw});}"
     "var dcd=Object.getOwnPropertyDescriptor(IF,'contentDocument');if(dcd&&dcd.get){var _gd=dcd.get;var ngd=function(){var d=_gd.call(this);try{if(d&&d.defaultView)patchRealm(d.defaultView);}catch(e){}return d;};Object.defineProperty(IF,'contentDocument',{configurable:true,enumerable:dcd.enumerable,get:ngd});}"
     "}}catch(e){}"
    "})();";
    tpl = [tpl stringByReplacingOccurrencesOfString:@"__SEED__" withString:seedStr];
    tpl = [tpl stringByReplacingOccurrencesOfString:@"__SW__" withString:sw];
    tpl = [tpl stringByReplacingOccurrencesOfString:@"__SH__" withString:sh];
    tpl = [tpl stringByReplacingOccurrencesOfString:@"__DPR__" withString:dpr];
    return tpl;
}

static id (*orig_init)(id, SEL, CGRect, id);

// 12.11 Seed канваса из СПУФ-idfv: klazwebfp в процессе аппки (ebc) НЕ имеет доступа к
// group.com.apple.safari, зато identifierForVendor тут ХУКНУТ твиком KleinGuard → отдаёт
// спуф-idfv. Берём первые 32 бита → seed канваса КОГЕРЕНТЕН нативному отпечатку акка,
// уникален per акк (idfv ротируется с персоной), работает без App Group. Fallback = g_seed.
static unsigned long seed_from_idfv(void) {
    @try {
        Class UID = NSClassFromString(@"UIDevice");
        if (!UID) return g_seed;
        id dev = ((id(*)(id,SEL))objc_msgSend)((id)UID, @selector(currentDevice));
        id uuid = dev ? ((id(*)(id,SEL))objc_msgSend)(dev, @selector(identifierForVendor)) : nil;
        NSString *s = uuid ? ((NSString*(*)(id,SEL))objc_msgSend)(uuid, @selector(UUIDString)) : nil;
        if (s.length >= 8) {
            unsigned long v = (unsigned long) strtoul([[s substringToIndex:8] UTF8String], NULL, 16);
            if (v) return v & 0xFFFFFFFFUL;
        }
    } @catch (__unused id e) {}
    return g_seed;
}

// 2g: BAP hidden webview canvas. BAP runs its own about:blank document via
// loadHTMLString:baseURL:, so the generic KlazWebFP user script does not reach
// the value-producing canvas (klaz_sensor_full.txt showed the same real hash
// ce21df... on every account). Inject an edge-only per-account canvas noise
// into that document only. Local toString mask is scoped to the BAP realm.
static NSString *buildBAPCanvasJS(void) {
    unsigned long s = g_seed;
    if (s == 0x5bd1e995UL) s = seed_from_idfv();
    NSString *seed = [NSString stringWithFormat:@"%lu", s & 0xFFFFFFFFUL];
    NSString *sw = [NSString stringWithFormat:@"%d", g_sw];
    NSString *sh = [NSString stringWithFormat:@"%d", g_sh];
    NSString *dpr = [NSString stringWithFormat:@"%.1f", g_dpr];
    NSString *tpl =
    @"(function(){"
     "if(window.__kg_bap_canvas)return;window.__kg_bap_canvas=1;"
     "var S=__SEED__>>>0;if(!S)return;"
     "function rng(s){s=s>>>0;return function(){s=(s+0x6D2B79F5)>>>0;var t=Math.imul(s^(s>>>15),1|s);"
     "t=(t+Math.imul(t^(t>>>7),61|t))^t;return(((t^(t>>>14))>>>0)/4294967296);};}"
     "var _nts=Function.prototype.toString;"
     "var _pw=(typeof WeakMap!=='undefined')?new WeakMap():null;"
     "function mark(fn,nm){try{if(_pw)_pw.set(fn,nm);}catch(e){}return fn;}"
     "var _newts=function toString(){try{if(_pw&&_pw.has(this))return 'function '+_pw.get(this)+'() { [native code] }';}catch(e){}return _nts.call(this);};"
     "try{Object.defineProperty(Function.prototype,'toString',{value:_newts,writable:true,configurable:true});}catch(e){}"
     "mark(_newts,'toString');""function sget(v){var f=function(){return v;};return mark(f,'get');}""try{Object.defineProperty(Screen.prototype,'width',{get:sget(__SW__),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(Screen.prototype,'height',{get:sget(__SH__),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(Screen.prototype,'availWidth',{get:sget(__SW__),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(Screen.prototype,'availHeight',{get:sget(__SH__),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(Screen.prototype,'colorDepth',{get:sget(24),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(Screen.prototype,'pixelDepth',{get:sget(24),configurable:true,enumerable:true});}catch(e){}""try{Object.defineProperty(window,'devicePixelRatio',{get:sget(__DPR__),configurable:true,enumerable:true});}catch(e){}"
     "var _edge=function(d,wd,ht){var R=rng(S),T=10;for(var y=0;y<ht;y++){for(var x=0;x<wd;x++){var i=(y*wd+x)<<2,E=0;"
     "if(x+1<wd){var j=i+4;if(Math.abs(d[i]-d[j])+Math.abs(d[i+1]-d[j+1])+Math.abs(d[i+2]-d[j+2])>T)E=1;}"
     "if(!E&&y+1<ht){var k=i+(wd<<2);if(Math.abs(d[i]-d[k])+Math.abs(d[i+1]-d[k+1])+Math.abs(d[i+2]-d[k+2])>T)E=1;}"
     "if(E){var n=(R()*3|0)-1;d[i]=(d[i]+n)&255;d[i+1]=(d[i+1]+n)&255;d[i+2]=(d[i+2]+n)&255;}}}};"
     "var _gid=null;"
     "try{var C=CanvasRenderingContext2D.prototype;if(C&&C.getImageData){_gid=C.getImageData;var _ngid=function getImageData(){var r=_gid.apply(this,arguments);try{_edge(r.data,r.width,r.height);}catch(e){}return r;};mark(_ngid,'getImageData');C.getImageData=_ngid;}}catch(e){}"
     "try{var O=OffscreenCanvasRenderingContext2D.prototype;if(O&&O.getImageData){var _og=O.getImageData;var _nog=function getImageData(){var r=_og.apply(this,arguments);try{_edge(r.data,r.width,r.height);}catch(e){}return r;};mark(_nog,'getImageData');O.getImageData=_nog;}}catch(e){}"
     "var _mk=function(src){var wd=src.width,ht=src.height;var t=document.createElement('canvas');t.width=wd;t.height=ht;var tc=t.getContext('2d');tc.drawImage(src,0,0);try{var im=(_gid?_gid.apply(tc,[0,0,wd,ht]):tc.getImageData(0,0,wd,ht));_edge(im.data,wd,ht);tc.putImageData(im,0,0);}catch(e){}return t;};"
     "try{var H=HTMLCanvasElement.prototype;if(H&&H.toDataURL){var _t=H.toDataURL;var _nt=function toDataURL(){try{if(this.width&&this.height){return _t.apply(_mk(this),arguments);}}catch(e){}return _t.apply(this,arguments);};mark(_nt,'toDataURL');H.toDataURL=_nt;}"
     "if(H&&H.toBlob){var _b=H.toBlob;var _nb=function toBlob(){try{if(this.width&&this.height){return _b.apply(_mk(this),arguments);}}catch(e){}return _b.apply(this,arguments);};mark(_nb,'toBlob');H.toBlob=_nb;}}catch(e){}"
    "})();";
    tpl = [tpl stringByReplacingOccurrencesOfString:@"__SEED__" withString:seed];
    tpl = [tpl stringByReplacingOccurrencesOfString:@"__SW__" withString:sw];
    tpl = [tpl stringByReplacingOccurrencesOfString:@"__SH__" withString:sh];
    tpl = [tpl stringByReplacingOccurrencesOfString:@"__DPR__" withString:dpr];
    return tpl;
}

static WKNavigation *(*orig_loadHTML)(id, SEL, NSString *, NSURL *);
static WKNavigation *klaz_loadHTML(id self, SEL _cmd, NSString *html, NSURL *baseURL) {
    NSString *send = html;
    @try {
        BOOL bap = (html && ([html containsString:@"cf-sdk"] ||
                             [html containsString:@"serverSideSignal"] ||
                             [html containsString:@"pureJsSignal"]));
        @try {
            NSString *lp = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kg_sensor.log"];
            FILE *f = fopen(lp.UTF8String, "a");
            if (f) { fprintf(f, "[BAPFP] loadHTML len=%lu bap=%d head=%.140s\n",
                             (unsigned long)html.length, bap ? 1 : 0,
                             html.UTF8String ?: ""); fclose(f); }
        } @catch (__unused id x) {}
        if (!bap) return orig_loadHTML(self, _cmd, html, baseURL);
        NSString *js = buildBAPCanvasJS();
        if (js.length) {
            NSString *inj = [NSString stringWithFormat:@"<script>%@</script>", js];
            NSRange head = [html rangeOfString:@"<head>" options:NSCaseInsensitiveSearch];
            if (head.location != NSNotFound) {
                send = [html stringByReplacingCharactersInRange:NSMakeRange(NSMaxRange(head), 0) withString:inj];
            } else {
                send = [inj stringByAppendingString:html];
            }
            @try {
                NSString *lp = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kg_sensor.log"];
                FILE *f = fopen(lp.UTF8String, "a");
                if (f) { fprintf(f, "[BAPFP] canvas injected seed=%lu\n", g_seed & 0xFFFFFFFFUL); fclose(f); }
            } @catch (__unused id x) {}
        }
    } @catch (__unused id e) { send = html; }
    return orig_loadHTML(self, _cmd, send, baseURL);
}

static id klaz_init(id self, SEL _cmd, CGRect frame, id config) {
    @try {
        // Ленивая сборка JS при первом WKWebView: аппка запущена, хук idfv активен, персона акка
        // выставлена → seed канваса когерентен нативному отпечатку. g_js сбрасывается с перезагрузкой
        // dylib (каждый акк = вайп + релонч = свежий idfv = свежий seed).
        if (!g_js) {
            typedef void (*kg_ps_t)(int *, int *, double *);
            kg_ps_t psfn = (kg_ps_t)dlsym(RTLD_DEFAULT, "kg_persona_screen");
            if (psfn) {
                int pw = 0, ph = 0; double ps = 0;
                psfn(&pw, &ph, &ps);
                if (pw > 0 && ph > 0 && ps > 0) { g_sw = pw; g_sh = ph; g_dpr = ps; }
            }
            // В SafariViewService идентификатора для спуфа нет: IDFV там РЕАЛЬНЫЙ.
            // Брать его как canvas-seed нельзя — это привяжет все аккаунты к железу.
            NSString *bid = [[NSBundle mainBundle] bundleIdentifier] ?: @"";
            if (!g_seed_cfg && [bid isEqualToString:@"com.apple.SafariViewService"]) {
                unsigned long r = (unsigned long)(arc4random() & 0xFFFFFFFFUL);
                g_seed = r ? r : 0x9E3779B1UL;
            } else if (!g_seed_cfg) {
                unsigned long s = seed_from_idfv();
                if (s) g_seed = s;
            }
            g_js = [buildJS() stringByAppendingString:buildCaptureJS()];
            @try { NSString *lp=[NSTemporaryDirectory() stringByAppendingPathComponent:@"kg_sensor.log"];
                FILE *f=fopen(lp.UTF8String,"a"); if(f){fprintf(f,"[WEBFP] canvas seed=%lu (из idfv)\n",(unsigned long)g_seed);fclose(f);} } @catch(__unused id x){}
        }
        if (config && [config respondsToSelector:@selector(userContentController)]) {
            id ucc = ((id(*)(id,SEL))objc_msgSend)(config, @selector(userContentController));
            if (ucc && !g_cap_handler) g_cap_handler = [KGWebCapture new];
            if (ucc && g_cap_handler) {
                @try {
                    ((void(*)(id,SEL,id,id))objc_msgSend)(ucc,
                        @selector(addScriptMessageHandler:name:), g_cap_handler, @"kgcap");
                } @catch (__unused id e) {}
            }
            if (ucc && g_js) {
                Class WKUserScriptCls = NSClassFromString(@"WKUserScript");
                id script = [[WKUserScriptCls alloc] initWithSource:g_js
                                                      injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                                   forMainFrameOnly:NO];
                if (script) {
                    ((void(*)(id,SEL,id))objc_msgSend)(ucc, @selector(addUserScript:), script);
                    @try { NSString *lp=[NSTemporaryDirectory() stringByAppendingPathComponent:@"kg_sensor.log"];
                        FILE *f=fopen(lp.UTF8String,"a"); if(f){fprintf(f,"[WEBFP] WKWebView JS-отпечаток инжектнут\n====\n");fclose(f);} } @catch(__unused id x){}
                }
            }
        }
    } @catch (id e) {}
    return orig_init(self, _cmd, frame, config);
}

__attribute__((constructor))
static void klazwebfp_init(void) {
    @try {
        NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
        if ([bid isEqualToString:@"com.ebaykleinanzeigen.ebc"]) return; // app: only TMX rekey; 2u handles login WKWebView
        load_persona_screen();
        // g_js собирается ЛЕНИВО в klaz_init (чтобы хук idfv был активен для seed_from_idfv).
        Class cls = NSClassFromString(@"WKWebView");
        if (!cls) return;
        Method m = class_getInstanceMethod(cls, @selector(initWithFrame:configuration:));
        if (!m) return;
        orig_init = (id(*)(id,SEL,CGRect,id))method_getImplementation(m);
        method_setImplementation(m, (IMP)klaz_init);
        Method mh = class_getInstanceMethod(cls, @selector(loadHTMLString:baseURL:));
        if (mh) {
            orig_loadHTML = (WKNavigation *(*)(id,SEL,NSString*,NSURL*))method_getImplementation(mh);
            method_setImplementation(mh, (IMP)klaz_loadHTML);
        }
    } @catch (id e) {}
}
