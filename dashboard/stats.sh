[ "$(id -u)" = 0 ] || exit 1
cd /sys/kernel/dmabuf/buffers || exit 2
printf 'device %s %s %s\n' "$(getprop ro.product.model)" "$(getprop ro.soc.model)" "$(cat /sys/class/kgsl/kgsl-3d0/gpu_model 2>/dev/null)"
ls /sys/class/dma 2>/dev/null | awk 'END {print "channels", NR}'
ls /dev/dma_heap 2>/dev/null | awk 'END {print "heaps", NR}'
ls | awk '{p=$1"/size";q=$1"/exporter_name"; if ((getline bytes < p)>0 && (getline name < q)>0 && bytes~/^[0-9]+$/){print "item",$1,bytes,name;n[name]++;s[name]+=bytes}else missed++;close(p);close(q)} END{for(i in s)printf "buf %d %.0f %s\n",n[i],s[i],i;print "missed",missed+0}'
/system/bin/dmabuf_dump -o csv 2>/dev/null | awk '
/^\t.*:[0-9]+$/ {owner=substr($0,2);next}
/^"/ && owner!="" {sub(/^".*",/,""); split($0,a,","); if(a[4]~/^[0-9]+$/ && a[1]~/^[0-9]+$/)print "ref",a[4],a[1],owner}'
for f in /sys/devices/system/cpu/cpu[0-9]*/regs/identification; do
 [ -r "$f/midr_el1" ] || continue
 cpu=${f%/regs/identification}
 printf 'reg %s %s %s\n' "${cpu##*/}" "$(cat "$f/midr_el1")" "$(cat "$f/revidr_el1" 2>/dev/null)"
done
awk '/^(PageTables|SecPageTables):/ {sub(/:/,"",$1);print $1,$2}' /proc/meminfo
printf 'page %s\n' "$(getconf PAGE_SIZE)"
kg=/sys/class/kgsl/kgsl-3d0
for key in devfreq/cur_freq gpu_busy_percentage preempt_count; do
 [ ! -r "$kg/$key" ] || printf '%s %s\n' "$key" "$(cat "$kg/$key")"
done
awk -v hz="$(getconf CLK_TCK)" '{print "clock",$1,hz}' /proc/uptime
ps -A -o PID,RSS,NAME | awk 'NR>1 && $2>0 && $1~/^[0-9]+$/ {f="/proc/"$1"/stat";if((getline line < f)>0){sub(/^.*\) /,"",line);split(line,s," ");print "proc",$1,$2,s[20],s[12]+s[13],$3}close(f)}'
exit 0
