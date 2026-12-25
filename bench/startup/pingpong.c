// two processes hand a byte back and forth on one CPU for some seconds
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
int main(int c,char**v){double s=atof(v[1]);cpu_set_t m;CPU_ZERO(&m);CPU_SET(atoi(v[2]),&m);sched_setaffinity(0,sizeof m,&m);
int a[2],b[2];char x=0;if(pipe(a)||pipe(b))return 1;
if(!fork()){close(a[1]);while(read(a[0],&x,1)==1)if(write(b[1],&x,1)!=1)break;_exit(0);}
long n=0;double t=now();while(now()-t<s){for(int i=0;i<500;i++){if(write(a[1],&x,1)!=1||read(b[0],&x,1)!=1)return 1;}n+=500;}
printf("%.0f\n",n/(now()-t));close(a[1]);return 0;}
