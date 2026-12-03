#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <pcap/pcap.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static pcap_t *rx,*tx;
static unsigned char own[6],guest[6];
static int data_fd,ipv6;
static pcap_t *open_bridge(const char *name,int promiscuous){
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *p=pcap_create(name,error);
    if(!p)return NULL;
    pcap_set_snaplen(p,2048);pcap_set_timeout(p,50);pcap_set_immediate_mode(p,1);
    if(promiscuous)pcap_set_promisc(p,1);
    if(pcap_activate(p)<0||pcap_datalink(p)!=DLT_EN10MB||pcap_setnonblock(p,1,error)){
        pcap_close(p);return NULL;
    }
    return p;
}
void gg_bridge_close(void){if(rx)pcap_close(rx);if(tx)pcap_close(tx);rx=tx=NULL;}
int gg_bridge_open(const char *name,const unsigned char *mac,const unsigned char *client,int capture_ipv6){
    gg_bridge_close();rx=open_bridge(name,capture_ipv6);tx=open_bridge(name,0);if(!rx||!tx)return -1;
    ipv6=capture_ipv6;
    memcpy(own,mac,6);memcpy(guest,client,6);return 0;
}
static int receive_frame(unsigned char *out){
    struct pcap_pkthdr *h;const unsigned char *data;int rc=pcap_next_ex(rx,&h,&data);
    if(rc!=1)return rc;
    if(h->caplen!=h->len || h->len>1518)return 1;
    memcpy(out,data,h->len);return h->len;
}
int gg_vmnet_send(unsigned char *data,size_t size){return pcap_inject(tx,data,size)==(int)size?0:-1;}
// RFC 5227 probe before advertising a router address outside Fusion's pool.
int gg_vmnet_available(unsigned char *ip) {
    unsigned char f[60]={0},buf[65536];
    memset(f,255,6);memcpy(f+6,own,6);f[12]=8;f[13]=6;f[15]=1;f[16]=8;f[18]=6;f[19]=4;f[21]=1;
    memcpy(f+22,own,6);memcpy(f+38,ip,4);
    for(int attempt=0;attempt<3;attempt++){
        if(gg_vmnet_send(f,sizeof f))return -1;
        for(int i=0;i<12;i++){usleep(25000);
            for(int j=0;j<128;j++){int n=receive_frame(buf);if(n<0)return -1;if(!n)break;
                if(n>=42 && buf[12]==8 && buf[13]==6 && memcmp(buf+22,own,6) &&
                   (!memcmp(buf+28,ip,4)|| (!memcmp(buf+28,"\0\0\0\0",4)&&!memcmp(buf+38,ip,4))))return 0;
            }
        }
    }
    return 1;
}
static int write_all(int fd,const void *data,size_t n) {
    const unsigned char *p=data;
    while(n){ssize_t k=write(fd,p,n);if(k<0 && errno==EINTR)continue;if(k<=0)return -1;p+=k;n-=k;}
    return 0;
}

static void *capture(void *unused){
    (void)unused;
    struct pollfd pollfd={pcap_get_selectable_fd(rx),POLLIN,0};
    unsigned char buf[2048];
    for(;;){
        int n=receive_frame(buf);
        if(n<0)break;
        if(!n){int rc=poll(&pollfd,1,500);if(rc<0&&errno!=EINTR)break;if(pollfd.revents&(POLLERR|POLLHUP|POLLNVAL))break;continue;}
        if(n<14||memcmp(buf+6,guest,6))continue;
        uint16_t type=(uint16_t)buf[12]<<8|buf[13];
        if(type!=0x0806 && (type!=0x0800 || memcmp(buf,own,6)) &&
           (!ipv6 || type!=0x86dd || (memcmp(buf,own,6) && (buf[0]!=0x33 || buf[1]!=0x33))))continue;
        uint16_t len=htons(n);
        if(write_all(data_fd,&len,2)||write_all(data_fd,buf,n))break;
    }
    shutdown(data_fd,SHUT_RDWR);return NULL;
}
int gg_vmnet_capture(int fd){
    data_fd=fd;pthread_t thread;
    if (pthread_create(&thread,NULL,capture,NULL))return -1;
    pthread_detach(thread);return 0;
}
