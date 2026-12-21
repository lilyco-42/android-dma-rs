set -eu
umask 077
d=$(mktemp -d /data/local/tmp/lilygpu.XXXXXX)
trap 'rm -f "$d/probe"; rmdir "$d"' EXIT
cp "$src" "$d/probe"
chmod 700 "$d/probe"
if [ "$kind" = npu ]; then
 export LD_LIBRARY_PATH=/odm/lib64/aiframe:/vendor/lib64
 export ADSP_LIBRARY_PATH=/odm/lib64/aiframe/cdsp/signed
fi
"$d/probe"
