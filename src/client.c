#include "common.h"
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <signal.h>
#include <sys/time.h>
#include <time.h>
static int discover(char*ip) {
    int fd=socket(AF_INET,SOCK_DGRAM,0),one=1;
    struct timeval tv= {
        .tv_sec=2
    };
    setsockopt(fd,SOL_SOCKET,SO_BROADCAST,&one,sizeof one);
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
    struct sockaddr_in a= {
        .sin_family=AF_INET,.sin_port=htons(DISC),.sin_addr.s_addr=INADDR_BROADCAST
    };
    sendto(fd,"NETCART_DISCOVER",16,0,(void*)&a,sizeof a);
    char b[64];
    socklen_t n=sizeof a;
    ssize_t r=recvfrom(fd,b,sizeof b,0,(void*)&a,&n);
    close(fd);
    return r==12&&!memcmp(b,"NETCART 7443",12)&&inet_ntop(AF_INET,&a.sin_addr,ip,INET_ADDRSTRLEN);
}
static int events(void) {
    int fd=socket(AF_INET,SOCK_DGRAM,0),one=1;
    setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
    struct sockaddr_in a= {
        .sin_family=AF_INET,.sin_port=htons(EVENT),.sin_addr.s_addr=INADDR_ANY
    };
    struct ip_mreq m;
    inet_pton(AF_INET,GROUP,&m.imr_multiaddr);
    m.imr_interface.s_addr=INADDR_ANY;
    if(bind(fd,(void*)&a,sizeof a)<0||setsockopt(fd,IPPROTO_IP,IP_ADD_MEMBERSHIP,&m,sizeof m)<0) {
        perror("multicast");
        close(fd);
        return 1;
    }
    puts("Listening for advisory stock events...");
    for(;;) {
        char b[256];
        ssize_t n=recv(fd,b,sizeof b-1,0);
        if(n<0)break;
        b[n]=0;
        puts(b);
        fflush(stdout);
    }
    close(fd);
    return 1;
}
int main(int argc,char**argv) {
    signal(SIGPIPE,SIG_IGN);
    if(argc>1&&!strcmp(argv[1],"--events"))return events();
    char ip[INET_ADDRSTRLEN]="127.0.0.1";
    if(argc>1&&!strcmp(argv[1],"--discover")) {
        if(!discover(ip)) {
            fprintf(stderr,"Discovery failed; specify server IPv4\n");
            return 1;
        }
    } else if(argc>1) {
        if(strlen(argv[1])>=sizeof ip)return 1;
        strcpy(ip,argv[1]);
    }
    int rc=1,fd=-1;
    SSL_CTX*c=SSL_CTX_new(TLS_client_method());
    SSL*s=NULL;
    if(!c)goto done;
    SSL_CTX_set_min_proto_version(c,TLS1_2_VERSION);
    SSL_CTX_set_verify(c,SSL_VERIFY_PEER,NULL);
    if(SSL_CTX_load_verify_locations(c,"cert.pem",NULL)!=1)goto done;
    fd=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in a= {
        .sin_family=AF_INET,.sin_port=htons(PORT)
    };
    if(inet_pton(AF_INET,ip,&a.sin_addr)!=1||connect(fd,(void*)&a,sizeof a)<0) {
        perror("connect");
        goto done;
    }
    struct timeval tv= {
        .tv_sec=10
    };
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof tv);
    s=SSL_new(c);
    if(!s)goto done;
    SSL_set_fd(s,fd);
    SSL_set1_host(s,"netcart.local");
    if(SSL_connect(s)!=1) {
        fprintf(stderr,"TLS verification/handshake failed\n");
        goto done;
    }
    printf("Connected %s via %s\nCommands: SESSION, RESUME token, LIST, SEARCH name, ADD id qty, UPDATE id qty, REMOVE id, CART, CLEAR, CHECKOUT DEMO/COD, ORDER id qty DEMO/COD, PAY id SUCCESS/FAIL, ORDERS, TRACK id, CANCEL id, COMPANY token, PRODUCT, BATCH, OFFER, REPORT, RECALL, AUTH token, ALL, SHIP, RISK, PING, STATS, QUIT\n",ip,SSL_get_version(s));
    char in[CAP],out[CAP];
    while(fgets(in,sizeof in,stdin)) {
        if(!strchr(in,'\n')&&!feof(stdin)) {
            int ch;
            while((ch=getchar())!='\n'&&ch!=EOF) {
            }
            puts("Input too long");
            continue;
        }
        in[strcspn(in,"\r\n")]=0;
        struct timespec x,y;
        clock_gettime(CLOCK_MONOTONIC,&x);
        if(!sendmsg_tls(s,in)||!recvmsg_tls(s,out))goto done;
        clock_gettime(CLOCK_MONOTONIC,&y);
        printf("%s\n[RTT %.2f ms]\n",out,(y.tv_sec-x.tv_sec)*1000.0+(y.tv_nsec-x.tv_nsec)/1e6);
        if(!strcmp(in,"QUIT"))break;
    }
    rc=0;
    done:if(s) {
        SSL_shutdown(s);
        SSL_free(s);
    }
    if(fd>=0)close(fd);
    SSL_CTX_free(c);
    return rc;
}
