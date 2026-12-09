#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int dispatch(int op, int a, int b){
  switch(op){
    case 0: printf("add %d\n",a+b); return a+b;
    case 1: printf("sub %d\n",a-b); return a-b;
    case 2: puts("mul"); return a*b;
    case 3: if(b==0) abort(); return a/b;
    case 4: printf("%s\n", getenv("HOME")); return 4;
    case 5: puts("five"); return strlen("hello")+a;
    case 6: fprintf(stderr,"six\n"); return 6;
    case 7: return atoi("77")+b;
    case 9: puts("nine"); return 9;
    default: exit(2);
  }
}
int main(int c,char**v){ return dispatch(c, c+1, c-1); }
