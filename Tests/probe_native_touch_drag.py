import ctypes as c
from ctypes import wintypes as w
import json
from pathlib import Path
import sys
import threading
import time

import webview

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from PYAS_WindowDrag import enable_native_drag

css = (ROOT / 'Interface/static/css/style.css').read_text(encoding='utf-8')
html = '<html><head><style>' + css + '''
.pyas-drag-region{position:absolute;inset:0;background:#abcdef}
#control{position:absolute;left:180px;top:80px;width:160px;height:80px}
</style></head><body><div class="pyas-drag-region"><button id="control" onclick="clicks++">Control</button></div>
<script>window.clicks=0;window.absoluteMoves=0;window.addEventListener('pywebviewready',()=>{
const original=pywebview._jsApiCallback;pywebview._jsApiCallback=function(name,args,id){
if(name==='pywebviewMoveWindow')absoluteMoves++;return original.call(this,name,args,id)};});</script></body></html>'''
window = webview.create_window('PYAS isolated native drag validation', html=html, x=350,y=250,
    width=500,height=350,frameless=True,easy_drag=False,on_top=True)
window.events.before_show += lambda: enable_native_drag(window)
loaded=threading.Event()
window.events.loaded += lambda: loaded.set()
user=c.WinDLL('user32',use_last_error=True)

class Pointer(c.Structure):
    _fields_=[('pointerType',w.DWORD),('pointerId',w.UINT),('frameId',w.UINT),('pointerFlags',w.UINT),
        ('sourceDevice',w.HANDLE),('hwndTarget',w.HWND),('ptPixelLocation',w.POINT),('ptHimetricLocation',w.POINT),
        ('ptPixelLocationRaw',w.POINT),('ptHimetricLocationRaw',w.POINT),('dwTime',w.DWORD),('historyCount',w.UINT),
        ('InputData',c.c_int),('dwKeyStates',w.DWORD),('PerformanceCount',c.c_uint64),('ButtonChangeType',c.c_int)]

class Touch(c.Structure):
    _fields_=[('pointerInfo',Pointer),('touchFlags',w.UINT),('touchMask',w.UINT),
        ('rcContact',w.RECT),('rcContactRaw',w.RECT),('orientation',w.UINT),('pressure',w.UINT)]

user.GetWindowRect.argtypes=[w.HWND,c.POINTER(w.RECT)]
user.InjectTouchInput.argtypes=[w.UINT,c.POINTER(Touch)]
user.InitializeTouchInjection.argtypes=[w.UINT,w.DWORD]
user.SetForegroundWindow.argtypes=[w.HWND]
result={}

def exercise():
    active=False
    touch=Touch()
    def inject(x,y,flags):
        touch.pointerInfo.pointerType=2
        touch.pointerInfo.pointerId=0
        touch.pointerInfo.pointerFlags=flags
        touch.pointerInfo.ptPixelLocation=w.POINT(x,y)
        touch.touchMask=7
        touch.rcContact=w.RECT(x-2,y-2,x+2,y+2)
        touch.orientation,touch.pressure=90,512
        if not user.InjectTouchInput(1,c.byref(touch)):
            raise c.WinError(c.get_last_error())
    def rect():
        r=w.RECT()
        if not user.GetWindowRect(window.native.Handle.ToInt64(),c.byref(r)):
            raise c.WinError(c.get_last_error())
        return [r.left,r.top,r.right,r.bottom]
    def gesture(route):
        nonlocal active
        before=rect()
        x,y=before[0]+70,before[1]+130
        inject(x,y,0x10006)
        active=True
        samples=[]
        for dx,dy in route:
            time.sleep(0.025)
            inject(x+dx,y+dy,0x20006)
            samples.append(rect()[:2])
        time.sleep(0.04)
        dx,dy=route[-1]
        inject(x+dx,y+dy,0x40000)
        active=False
        time.sleep(0.12)
        after=rect()
        actual=[after[0]-before[0],after[1]-before[1]]
        assert abs(actual[0]-dx)<=3 and abs(actual[1]-dy)<=3,(actual,[dx,dy])
        assert all(abs(pos[0]-(before[0]+offset[0]))<20 and abs(pos[1]-(before[1]+offset[1]))<20
            for pos,offset in zip(samples,route)), 'unexpected jump or cumulative drift'
        return {'expected':[dx,dy],'actual':actual,'samples':len(samples)}
    try:
        if not loaded.wait(12): raise RuntimeError('document timeout')
        time.sleep(0.5)
        user.SetForegroundWindow(window.native.Handle.ToInt64())
        if not user.InitializeTouchInjection(1,3): raise c.WinError(c.get_last_error())
        result['short_drag']=gesture([(i*4,i*2) for i in range(1,31)])
        route=[]
        for cycle in range(4):
            route.extend((i*3,i) for i in range(1,41))
            route.extend((i*3,i) for i in range(39,-1,-1))
        route.extend((i*2,i) for i in range(1,41))
        result['long_drag']=gesture(route)
        before=rect()
        x,y=before[0]+325,before[1]+150
        inject(x,y,0x10006)
        active=True
        time.sleep(0.07)
        inject(x,y,0x20006)
        time.sleep(0.04)
        inject(x,y,0x40000)
        active=False
        time.sleep(0.2)
        result['control_clicks']=window.evaluate_js('clicks')
        assert result['control_clicks']==1 and rect()==before,'control was treated as a drag region'
        result['absolute_js_moves']=window.evaluate_js('absoluteMoves')
        assert result['absolute_js_moves']==0
        before=rect()
        x,y=before[0]+70,before[1]+130
        if not user.SetCursorPos(x,y): raise c.WinError(c.get_last_error())
        user.mouse_event(2,0,0,0,0)
        active=True
        for i in range(1,16):
            time.sleep(0.025)
            user.SetCursorPos(x+i*4,y+i*2)
        user.mouse_event(4,0,0,0,0)
        active=False
        time.sleep(0.15)
        after=rect()
        result['mouse_drag']=[after[0]-before[0],after[1]-before[1]]
        assert result['mouse_drag']==[60,30],result['mouse_drag']
        result['passed']=True
    except Exception as error:
        result['error']=repr(error)
    finally:
        if active:
            try: inject(touch.pointerInfo.ptPixelLocation.x,touch.pointerInfo.ptPixelLocation.y,0x48000)
            except Exception: pass
            user.mouse_event(4,0,0,0,0)
        window.destroy()

threading.Thread(target=exercise,daemon=True).start()
webview.start(gui='edgechromium',private_mode=False,storage_path=str(Path(__file__).parent/'native-drag-test-profile'))
print(json.dumps(result),flush=True)
sys.exit(0 if result.get('passed') else 1)
