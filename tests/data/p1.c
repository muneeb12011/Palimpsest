typedef unsigned long DWORD; typedef void* HANDLE;
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD);
__declspec(dllimport) int __stdcall WriteFile(HANDLE,const void*,DWORD,DWORD*,void*);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) HANDLE __stdcall LoadLibraryA(const char*);
__declspec(dllimport) void* __stdcall GetProcAddress(HANDLE,const char*);
static int fib(int n){ return n<2?n:fib(n-1)+fib(n-2); }
int sw(int x){ switch(x){case 0:return GetStdHandle(1)?1:0; case 1:return fib(7); case 2:return 22; case 3:return x*x; case 4:return fib(x); case 5:return 55; case 6:return 66; default:return -1;} }
int mainCRTStartup(void){
  DWORD w; const char msg[]="hello from palimpsest pe test\n";
  WriteFile(GetStdHandle((DWORD)-11),msg,sizeof msg-1,&w,0);
  void*p=GetProcAddress(LoadLibraryA("user32.dll"),"MessageBoxA"); (void)p;
  ExitProcess(sw(3)+fib(10)); return 0; }
