/* SPDX-License-Identifier: MIT
 * Invoked only after an exact authorized_keys match. Reuse the existing
 * statically linked OpenSSL provider rather than embedding a second copy.
 * Fixed-size public inputs only. No secrets, user arguments or shell. */
#define COMPOSITE_NAME "ssh-mldsa44-ed25519"
static int composite_signature(const unsigned char *blob,buffer *packet,const buffer *message) {
 unsigned char input[1344+2484+64];
 hash_state hs;
 if(packet->len-packet->pos!=2515 || buf_getint(packet)!=2511 ||
    buf_getint(packet)!=19 || memcmp(buf_getptr(packet,19),COMPOSITE_NAME,19))
  return DROPBEAR_FAILURE;
 buf_incrpos(packet,19);
 if(buf_getint(packet)!=2484)return DROPBEAR_FAILURE;
 memcpy(input,blob+27,1344);
 memcpy(input+1344,buf_getptr(packet,2484),2484);
 buf_incrpos(packet,2484);
 if(sha512_init(&hs)!=CRYPT_OK || sha512_process(&hs,message->data,message->len)!=CRYPT_OK ||
    sha512_done(&hs,input+1344+2484)!=CRYPT_OK)return DROPBEAR_FAILURE;
 int fds[2],status;
 if(pipe(fds))return DROPBEAR_FAILURE;
 /* Smaller than one Linux pipe page. Close the write end before forking. */
 ssize_t n=write(fds[1],input,sizeof(input));
 close(fds[1]);
 if(n!=(ssize_t)sizeof(input)){close(fds[0]);return DROPBEAR_FAILURE;}
 sigset_t blocked,old;
 sigemptyset(&blocked);sigaddset(&blocked,SIGCHLD);
 if(sigprocmask(SIG_BLOCK,&blocked,&old)){close(fds[0]);return DROPBEAR_FAILURE;}
 pid_t child=fork();
 if(child==0){
  if(dup2(fds[0],STDIN_FILENO)<0)_exit(125);
  for(int i=3;i<256;i++)close(i);
  signal(SIGALRM,SIG_DFL);
  alarm(4);
  char *const argv[]={"management-runtime","--verify-composite",NULL};
  char *const env[]={NULL};
  execve("/usr/libexec/management-runtime",argv,env);
  _exit(126);
 }
 close(fds[0]);
 pid_t done=-1;
 if(child>0)do{done=waitpid(child,&status,0);}while(done<0&&errno==EINTR);
 sigprocmask(SIG_SETMASK,&old,NULL);
 return child>0 && done==child && WIFEXITED(status) && WEXITSTATUS(status)==0 ?
   DROPBEAR_SUCCESS : DROPBEAR_FAILURE;
}
