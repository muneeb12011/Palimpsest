#include <stdio.h>
#include <string.h>
int main(int c,char**v){
  volatile char a[16]; a[0]='c';a[1]='m';a[2]='d';a[3]='.';a[4]='e';a[5]='x';a[6]='e';a[7]=0;
  volatile unsigned long long k[2]; k[0]=0x2f6e69622f7461ULL; /* /bin/sh style */ 
  puts((char*)a); return strlen((char*)k)+c; }
