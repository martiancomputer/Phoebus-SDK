/* Render the production profile for an isolated pair. No installed state. */
#include "../administration.c"
int main(int argc,char **argv) {
  char out[2048];
  if (argc!=3) return 2;
  int side=atoi(argv[1]);
  struct ike_profile p={.enabled=true,.responder=side==2};
  if (!strcmp(argv[2],"psk")) {
    strcpy(p.auth,"psk");
    if (fread(p.secret,1,64,stdin)!=64) return 2;
  } else strcpy(p.auth,"pubkey");
  snprintf(p.local_id,sizeof(p.local_id),"site%d.example",side);
  snprintf(p.remote_id,sizeof(p.remote_id),"site%d.example",3-side);
  snprintf(p.peer,sizeof(p.peer),"192.0.2.%d",3-side);
  snprintf(p.remote,sizeof(p.remote),"198.18.%d.0/24",3-side);
  int n=ike_render(&p,side==1?"198.18.1.0/24":"198.18.2.0/24",out,sizeof(out));
  return n<0 || fwrite(out,1,n,stdout)!=(size_t)n;
}
