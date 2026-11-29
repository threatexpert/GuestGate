#include <arpa/inet.h>
#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <pcap/pcap.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// This is the only privileged component. Its control stream transports raw
// Ethernet frames on one private peer. It has no proxy or Keychain credentials.
static char left[IFNAMSIZ], right[IFNAMSIZ];
static unsigned left_index, right_index;
static volatile sig_atomic_t stopping;
static void stop(int signo) { (void)signo; stopping = 1; }
static int ifconfig(const char *name, const char *command, const char *argument) {
    char *const args[] = {"/sbin/ifconfig", (char *)name, (char *)command, (char *)argument, NULL};
    char *const env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0);
    pid_t p;
    int rc = posix_spawn(&p, args[0], &actions, NULL, args, env);
    posix_spawn_file_actions_destroy(&actions);
    if (rc) return -1;
    int status;
    while (waitpid(p, &status, 0) < 0) { if (errno != EINTR) return -1; }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}
static void cleanup(void) {
    if (left_index && if_nametoindex(left) == left_index) ifconfig(left, "destroy", NULL);
    if (right_index && if_nametoindex(right) == right_index) ifconfig(right, "destroy", NULL);
}
static int fail(const char *msg) { dprintf(1,"ERROR %s\n",msg); return 1; }
// Match the bridge by its actual member on every check. BSD bridge numbers
// are recycled when a VM sleeps or another virtual network starts.
static bool private_topology(void) {
    int pipefd[2]; if(pipe(pipefd))return false;
    posix_spawn_file_actions_t a;
    posix_spawn_file_actions_init(&a);
    posix_spawn_file_actions_addopen(&a,0,"/dev/null",O_RDONLY,0);
    posix_spawn_file_actions_adddup2(&a,pipefd[1],1);
    posix_spawn_file_actions_addclose(&a,pipefd[0]);
    char *const args[]={"/sbin/ifconfig","-a",NULL};
    char *const env[]={"LC_ALL=C","PATH=/usr/bin:/bin:/usr/sbin:/sbin",NULL};
    pid_t pid;int rc=posix_spawn(&pid,args[0],&a,NULL,args,env);
    posix_spawn_file_actions_destroy(&a);close(pipefd[1]);
    if(rc){close(pipefd[0]);return false;}
    FILE *f=fdopen(pipefd[0],"r");if(!f){close(pipefd[0]);waitpid(pid,NULL,0);return false;}
    int guests=0,status=0;bool ours=false,foreign=false,numbered=false,valid=true;
    char line[1024];
    while(fgets(line,sizeof line,f)) {
        if (!isspace((unsigned char)line[0])) {
            if(ours&&(foreign||numbered||guests>1))valid=false;
            ours=foreign=numbered=false;guests=0;continue;
        }
        char member[IFNAMSIZ],word[20];
        if(sscanf(line," member: %15s",member)==1) {
            if(!strcmp(member,left))ours=true;
            else if(!strcmp(member,right)){ours=true;foreign=true;}
            else if(!strncmp(member,"vmenet",6)&&member[6]&&strspn(member+6,"0123456789")==strlen(member+6))guests++;
            else foreign=true;
        }
        if(sscanf(line," %19s",word)==1&&(!strcmp(word,"inet")||!strcmp(word,"inet6")))numbered=true;
    }
    if(ours&&(foreign||numbered||guests>1))valid=false;
    if(ferror(f))valid=false;
    fclose(f);pid_t done;do{done=waitpid(pid,&status,0);}while(done<0&&errno==EINTR);
    return valid&&done==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0;
}
static bool unnumbered(char mac[18]) {
    if (if_nametoindex(left) != left_index || if_nametoindex(right) != right_index) return false;
    struct ifaddrs *all;
    if (getifaddrs(&all)) return false;
    bool valid = true;
    for (struct ifaddrs *a = all; a; a = a->ifa_next) {
        if (!a->ifa_addr || (strcmp(a->ifa_name,left) && strcmp(a->ifa_name,right))) continue;
        int family = a->ifa_addr->sa_family;
        if (family == AF_INET || family == AF_INET6) { valid = false; break; }
        if (family == AF_LINK && !strcmp(a->ifa_name,right)) {
            struct sockaddr_dl *d = (struct sockaddr_dl *)a->ifa_addr;
            if (d->sdl_alen == 6) {
                const unsigned char *m = (const unsigned char *)LLADDR(d);
                snprintf(mac,18,"%02x:%02x:%02x:%02x:%02x:%02x",m[0],m[1],m[2],m[3],m[4],m[5]);
            }
        }
    }
    freeifaddrs(all);
    return valid && mac[0];
}
static int full(int fd, bool output, void *data, size_t len) {
    unsigned char *cursor=data;
    while (len && !stopping) {
        ssize_t n=output?write(fd,cursor,len):read(fd,cursor,len);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        cursor+=n;len-=(size_t)n;
    }
    return len ? -1 : 0;
}
int main(int argc, char **argv) {
    if (argc!=3 || geteuid()!=0) return 1;
    struct sockaddr_un address={.sun_family=AF_UNIX};
    if (strlcpy(address.sun_path,argv[2],sizeof address.sun_path)>=sizeof address.sun_path) return 1;
    int sock=socket(AF_UNIX,SOCK_STREAM,0);
    struct stat console;
    uid_t user; gid_t group;
    if (sock<0 || connect(sock,(struct sockaddr *)&address,sizeof address) ||
        getpeereid(sock,&user,&group) || stat("/dev/console",&console) ||
        !user || user!=console.st_uid) return 1;
    if (dup2(sock,0)<0 || dup2(sock,1)<0) return 1;
    if (sock>2) close(sock);
    const char *key=argv[1];
    if (strlen(key)!=64 || strspn(key,"0123456789abcdef")!=64)
        return fail("虚拟机标识无效");
    const char *dir="/Library/Application Support/GuestGate-Fusion";
    if (mkdir(dir,0700) && errno!=EEXIST) return fail("无法建立专用网线目录");
    struct stat st;
    if (lstat(dir,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=0||(st.st_mode&0077))
        return fail("专用网线目录权限无效");
    char path[256];
    snprintf(path,sizeof path,"%s/vm-%s",dir,key);
    int lock=open(path,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    if (lock<0 || flock(lock,LOCK_EX|LOCK_NB)) return fail("这台虚拟机已有活动会话");
    snprintf(path,sizeof path,"%s/allocation",dir);
    int allocation=open(path,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    if (allocation<0 || flock(allocation,LOCK_EX)) return fail("无法分配专用网线");
    char seed[5]={0}; memcpy(seed,key,4);
    unsigned start=(unsigned)strtoul(seed,NULL,16)%10000;
    bool reserved=false;
    // A powered-off guest retains its Fusion backing. Never give that name to
    // a different guest, even in a later login or after a reboot.
    for (unsigned off=0;off<10000;off++) {
        unsigned id=10000+2*((start+off)%10000);
        snprintf(left,sizeof left,"feth%u",id);
        snprintf(right,sizeof right,"feth%u",id+1);
        if (if_nametoindex(left)||if_nametoindex(right)) continue;
        snprintf(path,sizeof path,"%s/slot-%u",dir,id);
        int owner=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        if (owner>=0) {
            char stored[65]={0};
            reserved=read(owner,stored,sizeof stored)==64 && !memcmp(key,stored,64);
            close(owner);
        } else if (errno==ENOENT) {
            owner=open(path,O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
            if (owner<0) return fail("无法保留专用接口名称");
            reserved=write(owner,key,64)==64 && fsync(owner)==0;
            close(owner);
            if (!reserved) return fail("无法保存专用接口名称");
        } else {
            return fail("无法核对专用接口所有权");
        }
        if (reserved) break;
    }
    close(allocation);
    if (!reserved) return fail("没有可用的专用接口名称");
    signal(SIGPIPE,SIG_IGN);signal(SIGTERM,stop);signal(SIGINT,stop);signal(SIGHUP,stop);
    atexit(cleanup);
    if (ifconfig(left,"create",NULL)) return fail("无法创建 Fusion 端虚拟接口");
    left_index=if_nametoindex(left);
    if (ifconfig(right,"create",NULL)) return fail("无法创建 GuestGate 端虚拟接口");
    right_index=if_nametoindex(right);
    if (ifconfig(left,"peer",right)||ifconfig(left,"up",NULL)||ifconfig(right,"up",NULL)) return fail("无法接通专用网线");
    char mac[18]={0};
    if (!unnumbered(mac)||!private_topology()) return fail("专用网线存在宿主机地址或其他网络成员");
    char err[PCAP_ERRBUF_SIZE];pcap_t *pc=pcap_create(right,err);
    if (!pc) return fail("无法打开 macOS 报文接口");
    pcap_set_snaplen(pc,2048);pcap_set_timeout(pc,50);pcap_set_immediate_mode(pc,1);
    if (pcap_activate(pc)<0||pcap_datalink(pc)!=DLT_EN10MB||pcap_setdirection(pc,PCAP_D_IN)||pcap_setnonblock(pc,1,err))
        return fail("无法启用专用以太网接口");
    int bpf=pcap_get_selectable_fd(pc);
    if (bpf<0) return fail("报文接口不可读");
    dprintf(1,"LINK %s %s\n",left,mac);
    struct pollfd fds[]={{0,POLLIN,0},{bpf,POLLIN,0}};
    time_t last=0;
    while (!stopping) {
        int n=poll(fds,2,500);
        if (n<0 && errno==EINTR) continue;
        if (n<0 || ((fds[0].revents|fds[1].revents)&(POLLHUP|POLLERR|POLLNVAL))) break;
        time_t now=time(NULL);
        if (now!=last) { if(!unnumbered(mac)||!private_topology()) break; last=now; }
        if (fds[0].revents&POLLIN) {
            uint16_t count;unsigned char frame[1518];
            if (full(0,false,&count,2)) break;
            size_t len=ntohs(count);
            if (len<14||len>sizeof frame||full(0,false,frame,len)||pcap_inject(pc,frame,len)!=(int)len) break;
        }
        // Drain libpcap's userspace batch, including packets already removed
        // from the kernel descriptor on the preceding wakeup.
        for (int i=0;i<128;i++) {
            struct pcap_pkthdr *h;const unsigned char *frame;
            int rc=pcap_next_ex(pc,&h,&frame);
            if (rc==0) break;
            if (rc<0) {stopping=1;break;}
            if (h->caplen!=h->len||h->caplen<14||h->caplen>1518) continue;
            uint16_t len=htons((uint16_t)h->caplen);
            if (full(1,true,&len,2)||full(1,true,(void*)frame,h->caplen)) {stopping=1;break;}
        }
    }
    pcap_close(pc);
    cleanup();left_index=right_index=0;
    return 0;
}
