import React,{useState,useEffect} from 'react';
import {createRoot} from 'react-dom/client';
import {RadialFillButton} from 'lilyco';
const mib=b=>(b/1048576).toFixed(2);
function Panel(){
 const prev=React.useRef(null);const [testing,lock]=useState(false);
 const [data,set]=useState(null),[state,status]=useState('idle'),[auto,toggle]=useState(false);
 function sample(){status('busy');window.Dma.sample()}
 useEffect(()=>{window.receive=text=>{
 const lines=text.trim().split('\n').map(x=>x.split(' '));
 const field=k=>lines.find(x=>x[0]===k)?.slice(1).join(' ');
 const rows=lines.filter(x=>x[0]==='buf').map(([,n,b,name])=>({n:+n,b:+b,name})).sort((a,b)=>b.b-a.b);
 const items=new Map();for(const [tag,id,size,name] of lines)if(tag==="item")items.set(id,{id,b:+size,name,refs:new Set()});
 for(const [tag,id,kb,...owner] of lines){const x=items.get(id);if(tag==="ref"&&x&&x.b===kb*1024)x.refs.add(owner.join(" "))}
 for(const row of rows)row.items=[...items.values()].filter(x=>x.name===row.name).sort((a,b)=>b.b-a.b);
 if(!field('device')||!rows.length){status('error');toggle(false);return}
 set({procs:loads(lines,items,prev),rows,field,regs:lines.filter(x=>x[0]==="reg"),time:new Date().toLocaleTimeString('zh-CN',{hour12:false}),bytes:rows.reduce((v,r)=>v+r.b,0),count:rows.reduce((v,r)=>v+r.n,0)});status('ok')};sample()},[]);
 useEffect(()=>{if(!auto||state!=='ok')return;const t=setTimeout(()=>{if(!document.hidden)sample();else toggle(false)},5000);return()=>clearTimeout(t)},[auto,state]);
 return <main><header><strong>◈　LILYCO <span>/ DMA</span></strong><span>{state==='busy'?'读取中…':state==='ok'?'✓ Root 已授权':'等待授权'}</span></header>
 <h1>DMA 数据面板</h1><p>{data?.field('device')||'本机诊断 · 只读模式'}</p>
 <section className="hero">DMA-BUF 总分配量<div className="num">{data?mib(data.bytes):'—'} <small>MiB</small></div><div className="grid">{[['缓冲区',data?.count],['DMA 通道',data?.field('channels')],['内存堆',data?.field('heaps')]].map(([k,v])=><div key={k}><b>{v??'—'}</b>{k}</div>)}</div></section>
 <nav><RadialFillButton disabled={state==='busy'} onClick={sample} surfaceColor="#98f0cf" inkColor="#101519">{data?'刷新数据':'请求 Root'}</RadialFillButton><label><input type="checkbox" checked={auto} onChange={e=>toggle(e.target.checked)}/> 每 5 秒刷新</label></nav>
 {state==='error'&&<p role="alert">未获 Root 或统计不可读。请在 SukiSU 或 KernelSU 中允许 Lilyco DMA 后重试。{data&&'下方为上次快照。'}</p>}
 {!data&&<p>请在系统授权窗口中确认。仅读取设备和分配统计，不读取缓冲区内容。</p>}
 <Gpu testing={testing} lock={lock}/><Npu testing={testing} lock={lock}/>{data&&<Processes rows={data.procs}/>}{data&&<Low data={data}/>}
 {data&&<><h3>导出器分布　<span>{data.time}</span></h3><p>点开查看引用进程与单块明细 · 跳过 {data.field('missed')} 项</p>{data.rows.map(r=><Breakdown key={r.name} row={r} total={data.bytes}/>)}</>}
 <p>统计来源：sysfs 和 dmabuf_dump。两次采样之间分配可能变化；进程名可能截短。只看元数据，不读取其他应用的缓冲区内容。</p></main>}
function Gpu({testing,lock}){
 const [busy,run]=useState(false),[res,show]=useState(null);
 useEffect(()=>{window.gpuDone=raw=>{lock(false);run(false);const ns=Number(raw.match(/elapsed=(\d+) ns/)?.[1]);show({raw,ns,ok:ns>0&&!raw.startsWith('失败')&&raw.includes('PASS: 1048576 bytes GPU XOR, source unchanged'),time:new Date().toLocaleTimeString('zh-CN')})}},[]);
 return <section><header><strong>GPU 实测</strong><button disabled={testing} onClick={()=>{lock(true);show(null);run(true);window.Dma.benchmark()}}>{busy?'运行中…':'运行测试'}</button></header>
 <p>OpenCL · 读取 1 MiB，异或 0x5A 后写入 1 MiB</p>
 {res&&(res.ok?<><strong>✓ 逐字节校验通过 · {res.time}</strong><div className="grid"><div><b>{(res.ns/1000).toFixed(2)}</b>内核 μs</div><div><b>{(2097152/res.ns).toFixed(2)}</b>有效 GB/s</div><div><b>0</b>错误字节</div></div><p>仅内核事件计时，不是总线带宽。</p></>:<p role="alert">测试失败 · 检查 Root 与 OpenCL 支持</p>)}
 {res&&<details><summary>实测日志</summary><pre>{res.raw||'未取得输出或超时'}</pre></details>}</section>}
function Breakdown({row:r,total}){
 const [limit,more]=useState(10),[filter,select]=useState('');
 const groups=new Map();for(const x of r.items){const key=x.refs.size>1?'多进程共享':Array.from(x.refs)[0]||'未匹配引用'; x.group=key;const g=groups.get(key)||{key,n:0,b:0};g.n++;g.b+=x.b;groups.set(key,g)}
 const shown=r.items.filter(x=>!filter||x.group===filter);
 return <details><summary>{r.name}　{mib(r.b)} MiB <span> · {(100*r.b/total).toFixed(1)}%</span><p>{r.n} 块 · {r.b.toLocaleString()} 字节</p></summary>
 <p>{r.name==='qcom,system'?'高通系统堆，可用于显示、图形等。不能仅靠堆名判断用途。':'导出器表示分配来源，不等于使用它的应用。'} 按观察到的引用分组，每块只计一次。</p>
 <table><thead><tr><th>引用分组 · 点选</th><th>块数</th><th>MiB</th></tr></thead><tbody>{[...groups.values()].sort((a,b)=>b.b-a.b).map(g=><tr key={g.key} onClick={()=>{select(filter===g.key?'':g.key);more(10)}}><td className="link">{filter===g.key?'✓ ':''}{g.key}</td><td>{g.n}</td><td>{mib(g.b)}</td></tr>)}</tbody></table>
 <strong>{filter||'全部缓冲区'} · {shown.length} 块</strong>{filter&&<p className="link" onClick={()=>select('')}>清除筛选</p>}
 {shown.slice(0,limit).map(x=><article key={x.id}><header>#{x.id}<strong>{(x.b/1024).toLocaleString()} KiB</strong></header><span>{[...x.refs].join(' · ')||'未匹配引用'}</span></article>)}
 {limit<shown.length&&<button onClick={()=>more(limit+30)}>继续显示</button>}</details>}
createRoot(document.getElementById('root')).render(<Panel/>);
function Low({data:{regs,field:f,time}}){
 const freq=Number(f('devfreq/cur_freq'));
 const metrics=[['KGSL · GPU 当前频率',freq?freq/1e6+' MHz':'—'],['GPU 忙碌率',f('gpu_busy_percentage')],['抢占计数',f('preempt_count')],['基础页大小',f('page')&&f('page')+' B'],...['PageTables','SecPageTables','VmPTE'].map((k,i)=>[['系统页表','系统二级页表','面板进程页表'][i]+' · '+k,f(k)?Number(f(k)).toLocaleString()+' KiB':'—'])];
 return <details><summary>寄存器与页表　<span>{time}</span></summary>
 {metrics.map(([k,v])=><article key={k}><header><span>{k}</span><strong>{v||'—'}</strong></header></article>)}
 <p>KGSL 驱动统计、/proc/meminfo 和面板 /proc/self/status。页表占用不是 DMA 缓冲区大小；SecPageTables 不等于 GPU 映射量。</p>
 <strong>ARM64 · CPU 标识寄存器</strong>
 {regs.map(([,cpu,mid,rev])=>{const n=Number(mid);const part=(n>>>4)&4095;return <details key={cpu}><summary>{cpu}　{({0xd80:'Cortex-A520',0xd81:'Cortex-A720',0xd82:'Cortex-X4'})[part]||'Part '+part.toString(16)}　r{(n>>>20)&15}p{n&15}</summary><pre>MIDR_EL1{'\n'}{mid}{'\n'}REVIDR_EL1{'\n'}{rev||'—'}{'\n'}Implementer 0x{(n>>>24).toString(16)} · Part 0x{part.toString(16)}</pre></details>})}
 <p>来源：CPU sysfs · regs/identification。未读取 GPU MMIO 或 SMMU 页表项。</p></details>
}
function Npu({testing,lock}){
 const [log,set]=useState(null),[busy,run]=useState(false);
 useEffect(()=>{window.npuDone=raw=>{set(raw||'未收到输出或超时');run(false);lock(false)}},[]);
 const ns=Number(log?.match(/HTP PASS avg_ns=(\d+)/)?.[1]);
 return <section><header><strong>NPU 实测 · HTP</strong><button disabled={testing} onClick={()=>{lock(true);run(true);set(null);window.Dma.npu()}}>{busy?'运行中…':'运行测试'}</button></header>
 <p>QNN · UINT8 量化 ReLU · 65,536 元素</p>
 {log&&<>{ns>0&&!log.startsWith('失败')?<><strong>✓ 全量校验通过 · {(ns/1000).toFixed(2)} μs</strong><p>预热 1 次，平均 5 次 graphExecute，含调用开销。普通张量，非 DMA-BUF 注册。</p></>:<p role="alert">HTP 不可用或校验失败 · 未回退 CPU</p>}<details><summary>实测日志</summary><pre>{log}</pre></details></>}
 </section>}
function loads(lines,items,prev){
 const [,time,hz]=lines.find(x=>x[0]==='clock')||[];
 const ticks=new Map(),refs=new Map(),rows=[];
 for(const item of items.values())for(const owner of item.refs){const id=owner.split(':').pop();refs.set(id,(refs.get(id)||0)+item.b)}
 for(const [kind,id,rss,start,tick,name] of lines){if(kind!=='proc'||!name)continue;
 const key=id+':'+start; ticks.set(key,+tick);const last=prev.current?.ticks.get(key);
 const delta=time-prev.current?.time;
 const cpu=delta>0&&hz>0&&tick>=last?(tick-last)*100/hz/delta:null;
 rows.push({id,name,rss:rss*1024,cpu,dma:refs.get(id)||0})}
 prev.current={time,ticks};return rows;
}
function Processes({rows}){
 const [query,search]=useState(''),[key,sort]=useState('cpu'),[limit,more]=useState(12);
 const filtered=rows.filter(r=>(r.name+' '+r.id).toLowerCase().includes(query.toLowerCase())).sort((a,b)=>(b[key]??-1)-(a[key]??-1)||b.rss-a.rss);
 return <details><summary>进程负载 · {rows.length} 个进程</summary><p>首次 CPU 需再次刷新。100% 表示一个核。RSS 为常驻内存，DMA 为引用量，共享块不可跨进程相加。</p>
 <input className="search" placeholder="搜索进程名 / PID" value={query} onChange={e=>{search(e.target.value);more(12)}}/>
 <nav>{[['cpu','CPU %'],['rss','RSS MiB'],['dma','DMA MiB']].map(([k,title])=><button className="sort" key={k} onClick={()=>sort(k)}>{key===k?'↓ ':''}{title}</button>)}</nav>
 {filtered.slice(0,limit).map(r=><article key={r.id}><strong>{r.name}</strong> <span>#{r.id}</span><header><span>CPU {r.cpu==null?'—':r.cpu.toFixed(1)+'%'}</span><span>RSS {mib(r.rss)}</span><span>DMA {r.dma?mib(r.dma):'—'}</span></header></article>)}
 {!filtered.length&&'无匹配进程'}{filtered.length>limit&&<button onClick={()=>more(limit+30)}>更多进程</button>}</details>}
