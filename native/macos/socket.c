#include <sys/socket.h>
#include <sys/un.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>

int gg_listen(const char *path) {
    struct sockaddr_un a={.sun_family=AF_UNIX};
    if (strlcpy(a.sun_path,path,sizeof a.sun_path)>=sizeof a.sun_path) return -1;
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    if(fd<0)return -1;
    if (fcntl(fd,F_SETFD,FD_CLOEXEC)||bind(fd,(struct sockaddr*)&a,sizeof a)||listen(fd,2)) {close(fd);return -1;}
    return fd;
}
// Only the authorized root link helper may supply the engine's data channel.
int gg_accept(int listener) {
    struct pollfd p={listener,POLLIN,0};
    if(poll(&p,1,200)<=0)return -1;
    int fd=accept(listener,NULL,NULL);uid_t u;gid_t g;
    if(fd>=0&&(getpeereid(fd,&u,&g)||u!=0||fcntl(fd,F_SETFD,FD_CLOEXEC))) {close(fd);return -1;}
    return fd;
}

// Pass one end as the engine's standard input. The opposite end must never
// leak into a child or the controller will not receive EOF if the engine dies.
int gg_control_pair(int pair[2]) {
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return -1;
    if (fcntl(pair[0], F_SETFD, FD_CLOEXEC) || fcntl(pair[1], F_SETFD, FD_CLOEXEC)) {
        close(pair[0]);
        close(pair[1]);
        return -1;
    }
    return 0;
}
