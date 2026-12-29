# Bounded text adapters for standard iw output and private scalar radio JSON.
# No input is executed. modes: channels, policy, scan.
function fail() { bad=1; exit 2 }
function allowed(ch, off, w, n, i) {
    n=w/20
    for(i=0;i<n;i++) {
        if(!ok[ch+4*i]) return 0
        if(w>=40&&!cap40[group[ch+4*i]])return 0
        if(w==80&&!cap80[group[ch+4*i]])return 0
    }
    if(w==40 && (no40[ch] || no40[ch+4] || plus[ch] || minus[ch+4])) return 0
    if(w==80) for(i=0;i<4;i++) if(no80[ch+4*i] || no40[ch+4*i]) return 0
    return 1
}
function put(ch,w,low,centre,sec) {
    if(w==20) { if(ok[ch]) print ch,freq[ch],freq[ch],0; return }
    if(!allowed(low,0,w)) return
    if(w==40) { sec=(ch==low?1:-1); centre=freq[low]+10 }
    else { sec=((ch-low)%8==0?1:-1); centre=freq[low]+30 }
    if((sec==1&&plus[ch])||(sec==-1&&minus[ch]))return
    print ch,freq[ch],centre,sec
}
function ws() { sub(/^[ \t\r\n]+/,"",json) }
function str( x,i,c,out) {
    if(substr(json,1,1)!="\"") fail()
    out=""
    for(i=2;i<=length(json);i++) {
        c=substr(json,i,1)
        if(c=="\"") { json=substr(json,i+1); return out }
        # Radio policy scalar strings require no escape sequences.
        if(c=="\\" || c ~ /[[:cntrl:]]/) fail()
        out=out c
    }
    fail()
}
function finish_bss() {
    if(!record) return
    if(!havefreq || !havesignal) fail()
    if(band==2 && (scan_freq<2412 || scan_freq>2484))return
    if(band==5 && (scan_freq<5000 || scan_freq>5900))return
    if(index("," own ",","," bssid ",")==0) {
        weight=int(120+signal); if(weight<1)weight=1; if(weight>120)weight=120
        if(band==2) print scan_freq+10*side,weight,(side?40:20)
        else print scan_freq,weight
    }
}
BEGIN { if(!band)band=5; if(!width)width=20; if(width!=20&&width!=40&&width!=80)fail() }
mode=="policy" { if(length(json)+length($0)>4096)fail(); json=json $0; next }
mode=="channels" {
    line=tolower($0)
    if($0 ~ /^[ \t]*Band [0-9]+:/) { bandgroup++; last=0 }
    if(line ~ /ht20\/ht40|he40\/2.4ghz|he40\/he80\/5ghz/)cap40[bandgroup]=1
    if(line ~ /vht capabilities|he40\/he80\/5ghz/)cap80[bandgroup]=1
    if($0 ~ /\* [0-9]+([.]0+)? MHz \[[0-9]+\]/) {
        x=$0; sub(/^.*\* /,"",x); split(x,a," "); f=a[1]+0
        x=$0; sub(/^.*\[/,"",x); sub(/\].*$/,"",x); ch=x+0
        last=ch
        valid=(band==2 ? ch>=1&&ch<=13&&f==2407+ch*5 : ((ch>=36&&ch<=48&&ch%4==0)||(ch>=149&&ch<=177&&(ch-149)%4==0))&&f==5000+ch*5)
        if(!valid) {last=0; next}
        if(seen[ch]++)fail()
        freq[ch]=f; ok[ch]=1; group[ch]=bandgroup; count++
    } else if($0 ~ /^[ \t]*(Band |valid interface|Supported commands|Supported interface)/)last=0
    if(last) {
        if(line ~ /disabled|no ir|radar|passive scan/)ok[last]=0
        if(line ~ /no ht40\+/)plus[last]=1
        if(line ~ /no ht40-/)minus[last]=1
        if(line ~ /no 40mhz|no ht40[^+-]/)no40[last]=1
        if(line ~ /no 80mhz/)no80[last]=1
    }
    next
}
# Rank legal channel geometries by MHz of overlap with nearby BSSs.
# Inputs are numeric rows from scan and channels, never raw scan text.
mode=="choose2" {
    if(NR==FNR) {
        if(NF!=3 || $1<2412 || $1>2484 || $2<1 || $2>120 || ($3!=20 && $3!=40)) fail()
        f[++n]=$1; power[n]=$2; span[n]=$3
        next
    }
    if(NF!=4 || $1<1 || $1>13 || $2!=2407+5*$1 || $3!=$2+10*$4 ||
       (width==20 ? $4!=0 : width!=40 || ($4!=1 && $4!=-1))) fail()
    score=0
    for(i=1;i<=n;i++) {
        lo=$3-width/2; hi=$3+width/2
        if(f[i]-span[i]/2>lo)lo=f[i]-span[i]/2
        if(f[i]+span[i]/2<hi)hi=f[i]+span[i]/2
        if(hi>lo)score+=power[i]*(hi-lo)
    }
    tie=($1==cur?0:($1==1||$1==6||$1==11)?1:2)
    if(!have || score<best || (score==best && tie<rank)) {
        have=1;best=score;rank=tie;choice=$0
    }
    next
}
mode=="scan" {
    if($0 ~ /^BSS /) {
        finish_bss(); record=1; side=0; havefreq=havesignal=0; records++
        if(records>4096)fail()
        bssid=tolower($2); sub(/\(.*/,"",bssid)
        if(bssid !~ /^[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]$/)fail()
    } else if($1=="freq:") {
        if(!record||havefreq++||$2!~/^[0-9]+([.]0+)?$/)fail(); scan_freq=$2+0
        if(scan_freq<2300||scan_freq>7200)fail()
    } else if(/secondary channel offset: above/) {side=1
    } else if(/secondary channel offset: below/) {side=-1
    } else if($1=="signal:") {
        if(!record||havesignal++||$2!~/^-?[0-9]+([.][0-9]+)?$/||$3!="dBm")fail()
        signal=$2+0; if(signal>0||signal< -150)fail()
    }
    next
}
END {
    if(bad)exit 2
    if(mode=="policy") {
        ws(); if(substr(json,1,1)!="{")fail(); json=substr(json,2); ws()
        while(substr(json,1,1)!="}") {
            key=str(); if(keys[key]++)fail(); ws(); if(substr(json,1,1)!=":")fail();json=substr(json,2);ws()
            if(substr(json,1,1)=="\"") { value=str(); types[key]="string" }
            else {
                if(!match(json,/^(true|false|null|-?[0-9]+([.][0-9]+)?)/))fail()
                value=substr(json,1,RLENGTH);json=substr(json,RLENGTH+1)
                types[key]=(value=="true"||value=="false"?"boolean":"number")
            }
            values[key]=value; ws()
            if(substr(json,1,1)==",") {json=substr(json,2);ws();if(substr(json,1,1)=="}")fail()}
            else if(substr(json,1,1)!="}")fail()
        }
        json=substr(json,2);ws();if(length(json))fail()
        if(types["enabled"]!="boolean"||types["channel"]!="string"||types["width"]!="number")fail()
        if(values["enabled"]!="true"||values["channel"]!="auto")exit 3
        if(values["width"]!="20"&&values["width"]!="40"&&values["width"]!="80")fail()
        print values["width"]
    } else if(mode=="channels") {
        if(!count)exit 2
        if(band==2) {
            if(width==80)exit 2
            for(ch=1;ch<=13;ch++) {
                if(width==20)put(ch,20,ch)
                else {if(ch<=9)put(ch,40,ch);if(ch>=5)put(ch,40,ch-4)}
            }
        } else {
            for(ch=36;ch<=177;ch++) {
                if(!ok[ch])continue
                if(width==20)put(ch,20,ch)
                else if(ch>=36&&ch<=48)put(ch,width,width==80?36:(ch<=40?36:44))
                else if(ch>=149&&ch<=177) {
                    low=149+int((ch-149)/(width/5))*width/5
                    put(ch,width,low)
                }
            }
        }
    } else if(mode=="scan") { finish_bss(); if(!records)exit 2 }
    else if(mode=="choose2") {if(!have || !n)exit 2; print choice}
    else exit 2
}
