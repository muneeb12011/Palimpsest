#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdint.h>
long double ld(long double a, long double b){ return sqrtl(a)*b + sinl(a)/b; }
double dd(double *a, double *b, int n){ double s=0; for(int i=0;i<n;i++) s+=a[i]*b[i]; return s; }
float ff(float *a, int n){ float s=0; for(int i=0;i<n;i++) s+=sqrtf(a[i]); return s; }
uint32_t crc(const uint8_t*p,size_t n){uint32_t c=~0u;while(n--){c^=*p++;for(int k=0;k<8;k++)c=(c>>1)^(0xEDB88320u&-(c&1));}return ~c;}
int sw(int x){switch(x){case 0:return 3;case 1:return 9;case 2:return x*x;case 3:return x-7;case 4:return 100;case 5:return -1;case 6:return 77;default:return 0;}}
struct S{int a;char b[13];double c;};
int cmp(const void*a,const void*b){return ((struct S*)a)->a-((struct S*)b)->a;}
int main(int argc,char**argv){
  struct S arr[64]; for(int i=0;i<64;i++){arr[i].a=rand();memset(arr[i].b,i,13);arr[i].c=i*1.5;}
  qsort(arr,64,sizeof arr[0],cmp);
  char buf[128]; snprintf(buf,sizeof buf,"%s %d %f",argv[0],argc,arr[0].c);
  printf("%s %d %Lf %u\n",buf,sw(argc),ld(argc,2),crc((uint8_t*)buf,strlen(buf)));
  unsigned long long x=argc; x=x*0x9E3779B97F4A7C15ull; __builtin_printf("%llu %d\n",x,__builtin_popcountll(x));
  return 0; }
