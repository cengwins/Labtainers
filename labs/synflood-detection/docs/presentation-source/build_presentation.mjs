// Editable academic slides built only from verified project measurements.
import fs from "node:fs/promises";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
const CODE = path.dirname(fileURLToPath(import.meta.url));
const packaged = path.basename(CODE) === "presentation-source";
const LAB = packaged ? path.resolve(CODE,"../..") : path.join(path.resolve(CODE,".."), "Labtainers/labs/synflood-detection");
const ROOT = packaged ? path.join(LAB,"docs/.build/presentation-work") : path.resolve(CODE,"..");
const MODULES = process.env.OAI_NODE_MODULES;
const SKILL = process.env.OAI_PRESENTATION_SKILL_DIR;
if (!MODULES || !SKILL) throw new Error("Set OAI_NODE_MODULES and OAI_PRESENTATION_SKILL_DIR");
process.env.RUNTIME_NODE_MODULES ??= MODULES;
const require = createRequire(pathToFileURL(path.join(MODULES, ".resolver.cjs")));
const { Presentation, PresentationFile } = await import(pathToFileURL(require.resolve("@oai/artifact-tool")));
const utils = await import(pathToFileURL(path.join(SKILL, "container_tools/artifact_tool_utils.mjs")));
const { defineLayoutSlot, fillLayoutSlot, addSlideNumber } = await import(pathToFileURL(
  path.join(SKILL, "container_tools/native_layout_slots.mjs")));
const preview = process.argv.includes("--methods-only");
const chartProbe = process.argv.includes("--chart-probe");
const d = preview ? null : JSON.parse(await fs.readFile(path.join(LAB, "data/presentation-data.json"), "utf8"));
const family = utils.resolvePresentationFont();
const C = { ink:"#142838", blue:"#2F5F89", gray:"#697680", pale:"#EAF0F5", light:"#F5F7F9", white:"#FFFFFF" };
const deck = Presentation.create({slideSize:{width:1280,height:720}});
const font = (size=18, color=C.ink, bold=false) => ({fontSize:`${size}pt`,typeface:family,color,bold,insets:0,verticalAlignment:"top"});
const master = deck.masters.add("Academic body");
const body = deck.layouts.add("Academic body"); body.setParentLayoutId(master.id);
const titleSlot = defineLayoutSlot(body,{name:"Title",type:"title",index:0,
  position:{left:72,top:38,width:1136,height:65},style:font(32,C.ink,true)});
const subtitleSlot = defineLayoutSlot(body,{name:"Subtitle",type:"subtitle",index:1,
  position:{left:72,top:110,width:1136,height:60},style:font(18,C.gray)});
const sourceSlot = defineLayoutSlot(body,{name:"Source",type:"body",index:2,
  position:{left:72,top:676,width:1060,height:24},style:{...font(11,C.gray),italic:true}});
addSlideNumber(body,{position:{left:1150,top:676,width:58,height:22},style:{...font(11,C.gray),alignment:"right"}});
const cover = deck.layouts.add("Academic cover");
const coverTitle = defineLayoutSlot(cover,{name:"Title",type:"title",index:0,
  position:{left:72,top:170,width:1110,height:160},style:font(44,C.ink,true)});
const coverSubtitle = defineLayoutSlot(cover,{name:"Subtitle",type:"subtitle",index:1,
  position:{left:72,top:358,width:1100,height:110},style:font(24,C.blue),bodySubtitle:false});
const slides=[], chartSources=[], tableOwners=[], chartOwners=[];
function text(scope,name,value,left,top,width,height,size=18,color=C.ink,bold=false){
  const s=scope.shapes.add({name,geometry:"textbox",position:{left,top,width,height},fill:"none",line:{style:"solid",fill:"none",width:0}});
  s.text=value;s.text.style=font(size,color,bold);return s;
}
function box(scope,name,value,left,top,width,height,fill=C.light,size=18){
  const s=scope.shapes.add({name,geometry:"rect",position:{left,top,width,height},fill,
    line:{style:"solid",fill:C.pale,width:1}});
  s.text=value;s.text.style={...font(size),insets:16,verticalAlignment:"middle"};return s;
}
function notes(slide,cues,sources){slide.speakerNotes.text=utils.makeSpeakerNotesParagraphs({cues,sources});}
function add(title,subtitle,source,cues=[]){
  const s=deck.slides.add();s.setLayout(body);s.background.fill=C.white;
  fillLayoutSlot(s,titleSlot,title);fillLayoutSlot(s,subtitleSlot,subtitle);
  const names={
    "Can handshake outcomes improve detection?":"Sources: IETF, TCP specification and SYN flooding mitigations",
    "One routed observer sees both directions":"Source: Laboratory topology and connectivity checks",
    "Traffic conditions separate volume from outcomes":"Source: Controlled laboratory traffic records",
    "Resolve each start cohort before classifying it":"Sources: TCP specification and protocol-state implementation",
    "Live decisions remain independently replayable":"Source: Live observation and replay verification",
    "Freeze calibration before held-out evaluation":"Source: Calibration records and experimental schedule",
    "Compare the paired held-out decisions":"Source: Held-out evaluation, 50 trials",
    "Condition-level recall exposes mixed-traffic losses":"Source: Held-out evaluation, 5 trials per condition",
    "Live delay must be read with episode misses":"Source: Live alert and generator timestamps",
    "Observation has measurable resource and timing costs":"Sources: Matched observer controls and horizon sensitivity",
    "Native assessment checks four independent objectives":"Source: Native Labtainers assessment",
    "A defense demonstration remains a scoped experiment":"Source: Recorded defense demonstration"
  };
  fillLayoutSlot(s,sourceSlot,names[title]??source);
  notes(s,cues,[source]);slides.push(s);return s;
}
function table(s,values,{left=72,top=205,width=1136,height=330,widths=null,size=18}={}){
  const t=s.tables.add({rows:values.length,columns:values[0].length,left,top,width,height,
    ...(widths?{columnWidths:widths}:{}),values});
  for(let r=0;r<values.length;r++) for(let c=0;c<values[0].length;c++){
    const cell=t.getCell(r,c);cell.fill=r===0?C.ink:(r%2?C.light:C.white);
    cell.text.style={...font(size,r===0?C.white:C.ink,r===0),insets:10,verticalAlignment:"middle"};
  }
  tableOwners.push(slides.length);return t;
}
function bars(s,categories,series,{left=72,top=205,width=1136,height=340,percent=false,max=null,source}={}){
  const style={typeface:family,fontSize:"17pt",fill:C.ink};
  const ch=s.charts.add("bar",{position:{left,top,width,height},title:"",titlePlacement:"none",categories,
    series:series.map((v,i)=>({...v,values:v.values.map(n=>percent?n:Number(n.toFixed(6))),
      fill:v.fill??[C.gray,C.blue][i%2],valuesFormatCode:percent?"0%":"0.0"})),
    hasLegend:true,legend:{position:"top",overlay:false,textStyle:style},
    barOptions:{direction:"column",grouping:"clustered",gapWidth:110,overlap:-60},
    xAxis:{textStyle:style,line:{style:"solid",fill:C.gray,width:1}},
    yAxis:{min:0,...(max===null?{}:{max}),numberFormatCode:percent?"0%":"0.0",textStyle:style,
      majorGridlines:{style:"solid",fill:C.pale,width:1}},
    dataLabels:{showValue:true,showLegendKey:false,showCategoryName:false,showSeriesName:false,
      showPercent:false,showBubbleSize:false,position:"outEnd",numberFormatCode:percent?"0%":"0.0",
      numberFormatSourceLinked:false,textStyle:style},
    chartFill:C.white,chartLine:{style:"solid",fill:"none",width:0},
    plotAreaFill:C.white,plotAreaLine:{style:"solid",fill:"none",width:0}});
  utils.applyPresentationChartFont(ch,{fontFamily:family});
  chartOwners.push(slides.length);chartSources.push(source+(percent?"":" Chart values rounded to six decimals; source JSON retains full precision."));return ch;
}
const p=value=>value===null?"N/A":(100*value).toFixed(1)+"%";
const num=value=>value===null?"N/A":value.toFixed(3);
// 1: Introductory cover; no exhibit, logo or unidentified author placeholder.
{
  const s=deck.slides.add();s.setLayout(cover);s.background.fill=C.white;
  fillLayoutSlot(s,coverTitle,"TCP SYN Flood Detection");
  fillLayoutSlot(s,coverSubtitle,"Connection rate, handshake outcomes\nand service availability");
  text(s,"Project context","A reproducible four-container Labtainers experiment",72,510,1136,60,20,C.gray);
  if(d?.authors?.length) text(s,"Authors",d.authors.join(" and "),72,592,1136,42,18,C.ink);
  notes(s,["Introduce the experimental question and the reusable lab artifact.",
    "Separate detector behavior from claims that the application became unavailable."],
    ["docs/technical-report.tex; RFC 4987, https://www.rfc-editor.org/rfc/rfc4987.html"]);
  slides.push(s);
}
{
  const s=add("Can handshake outcomes improve detection?",
    "A legitimate connection burst and unresolved SYN traffic can both raise the connection rate",
    "Sources: RFC 9293; RFC 4987; docs/technical-report.tex",
    ["Follow the three-way handshake and identify the final acknowledgment.","The research comparison applies a shared calibration false-positive ceiling."]);
  text(s,"Panel heading legitimate","Completed transaction",72,205,530,40,23,C.blue,true);
  box(s,"Completed handshake","SYN → SYN-ACK → ACK (+ HTTP)",72,260,530,105,C.pale,22);
  text(s,"Completed explanation","High volume can accompany normal service use.",72,397,510,112,22);
  text(s,"Panel heading unresolved","Unresolved attempt",676,205,530,40,23,C.blue,true);
  box(s,"Incomplete handshake","SYN → SYN-ACK → no final ACK",676,260,530,105,C.light,22);
  text(s,"Unresolved explanation","A passive observer needs a finite time horizon before deciding.",676,397,510,150,22);
}
{
  const s=add("One routed observer sees both directions",
    "The monitor joins both laboratory subnets and preserves endpoint addresses",
    "Sources: config/start.config; per-role network services; tests/verify_runtime.py",
    ["Read the actual individualized port in /etc/synflood-lab.json.","Docker bridge gateways use .254; lab router addresses use .1."]);
  const a=box(s,"Attacker","SYN source\n10.77.1.10",72,240,270,115,C.light,22);
  const c=box(s,"Benign client","HTTP client\n10.77.1.20",72,410,270,115,C.light,22);
  const m=box(s,"Monitor router","Monitor + router\n10.77.1.1 / 10.77.2.1",450,305,340,150,C.pale,21);
  const w=box(s,"Protected service","HTTP service\n10.77.2.10 : p",908,305,300,150,C.light,22);
  for(const [source,target] of [[a,m],[c,m],[m,w]]) s.shapes.connect(source,target,{kind:"elbow",
    fromSide:"right",toSide:"left",line:{style:"solid",fill:C.blue,width:2},
    head:{type:"arrow",width:"med",length:"med"},tail:{type:"arrow",width:"med",length:"med"}});
  text(s,"Topology note","Shared instance configuration: service port p and workload seed",450,505,750,80,20,C.gray);
}
{
  const s=add("Traffic conditions separate volume from outcomes",
    "Each trial lasts 120 seconds. Attacks run between seconds 30 and 90",
    "Sources: tests/run_full_evaluation.py; client/_bin/benign_workload.py; monitor/_bin/impair_network.py",
    ["Configured rates are targets; the exported records retain achieved rates and admissions.","The WSL kernel lacked netem, so a measured seeded relay implements the impairment condition."]);
  table(s,[ ["Component","Declared workload","Evidence retained"],
    ["Steady HTTP","2 fresh connections/s","Per-request success + latency"],
    ["Bursty HTTP","+100/s for 5 s every 20 s","Scheduled / admitted / skipped"],
    ["Controlled SYNs","0, 50, 200 or 500 SYN/s","Actual onset + achieved rate"],
    ["Impaired benign","50 ms + 1% loss per direction","Measured relay delay + loss"]
  ],{height:350,widths:[245,445,446],size:18});
  text(s,"Scope","Fixed lab targets, bounded duration, no spoofing",72,590,1120,50,20,C.blue);
}
{
  const s=add("Resolve each start cohort before classifying it",
    "The observer deduplicates initial SYNs and distinguishes completion from a matching reset",
    "Sources: monitor/_bin/syn_detector.py; RFC 9293; tests/test_detector.py",
    ["Attempt identity includes endpoint four-tuple and client initial sequence number.","Final ACK may carry data. Invalid ACKs and unmatched resets do not resolve an attempt.","The baseline can decide at cohort close; the enhanced rule waits for the horizon."]);
  box(s,"Cohort quantities","N = distinct starts     C = completions     X = matching resets",72,205,1136,80,C.pale,23);
  text(s,"Feature equations","R = N / 1 second\nU = (N − C − X) / N",72,330,530,140,28,C.ink,true);
  text(s,"Rate rule","Rate-only: R ≥ θB",680,325,510,55,24,C.gray,true);
  text(s,"Handshake rule","Handshake-aware:\nR ≥ θR and U ≥ θU",680,405,510,110,24,C.blue,true);
  text(s,"Observation horizon","Reference horizon τ = 2 seconds; empty cohorts never alert",72,565,1136,60,22,C.gray);
}
{
  const s=add("Live decisions remain independently replayable",
    "Measured emission time is retained separately from offline decision availability",
    "Sources: monitor/_bin/live_monitor.py; tests/experiment.py; tests/test_assessment.py",
    ["The service-facing interface avoids duplicate routed views.","Linux packet timestamps and a 250 ms reorder allowance support event ordering.","Drop, truncation, overflow or replay mismatch invalidates the run."]);
  const steps=[["Capture","One interface\nPacket timestamps"],["Observe","Bounded state\nLive decisions"],["Replay","Saved PCAP\nIndependent equality"]];
  steps.forEach((v,i)=>{box(s,v[0],v.join("\n\n"),72+i*398,235,340,220,i===1?C.pale:C.light,21);if(i<2)text(s,"Workflow arrow "+i,"→",426+i*398,315,45,60,30,C.blue);});
  text(s,"Evidence quality","Invalid evidence does not become a quiet classification",72,525,1136,70,24,C.ink,true);
}
{
  const s=add("Freeze calibration before held-out evaluation",
    "Both rules share a false-positive ceiling. Their selected rate thresholds can differ",
    "Sources: tests/evaluate.py; data/schedule.json; data/frozen-model.json",
    ["Ten calibration trials cover the ten conditions; grid rates are 20/50/100/200 and unresolved cutoffs .5/.8/.95.","Maximize recall under FPR ≤ 5%; conservative thresholds break ties.","Fifty held-out trials use five new seeds per condition. Adjacent cohorts are not independent replications."]);
  box(s,"Calibration stage","10 calibration trials\nFPR ceiling: 5%",72,220,340,170,C.light,23);
  text(s,"Freeze arrow","→",428,270,60,60,30,C.blue);
  box(s,"Frozen model","Freeze thresholds\nand record hashes",508,220,300,170,C.pale,23);
  text(s,"Evaluate arrow","→",824,270,60,60,30,C.blue);
  box(s,"Held out stage","50 held-out trials\n5 seeds / condition",902,220,306,170,C.light,23);
  text(s,"Reference labels","Labels use actual generator timing, with common six-second transition guards",72,450,1136,85,23);
  text(s,"Study model",d?`Frozen reference: θB = ${d.model.baseline_rate}/s; θR = ${d.model.rate}/s; θU = ${d.model.unresolved}`:
    "Final measurements are loaded only after the study is complete",72,566,1136,58,21,C.blue);
}
if(preview && chartProbe){
  const selection=JSON.parse(await fs.readFile(packaged?path.join(LAB,"data/frozen-model.json"):path.join(ROOT,"runtime/full-evaluation/frozen-model.json"),"utf8"));
  const base=selection.grid.find(r=>r.model.rate===selection.model.baseline_rate).rate;
  const aware=selection.grid.find(r=>r.model.rate===selection.model.rate && r.model.unresolved===selection.model.unresolved).handshake;
  const s=add("Calibration chart formatting check","Private authoring check using completed calibration measurements",
    "Source: runtime/full-evaluation/frozen-model.json, calibration grid");
  bars(s,["Precision","Recall","F1"],[{name:"Rate-only",values:[base.precision,base.recall,base.F1]},
    {name:"Handshake-aware",values:[aware.precision,aware.recall,aware.F1]}],
    {percent:true,max:1.12,source:"Completed calibration measurements from frozen-model.json, grid. Private chart-format check; these are not held-out evaluation results."});
  const second=add("Calibration false-positive formatting check","Private multi-chart check using completed calibration measurements",
    "Source: runtime/full-evaluation/frozen-model.json, calibration grid");
  bars(second,["FPR"],[{name:"Rate-only",values:[base.FPR]},{name:"Handshake-aware",values:[aware.FPR]}],
    {percent:true,max:.1,source:"Calibration false-positive rates from frozen-model.json. Private zero-value and multi-chart data check; not held-out results."});
}
if(!preview){
  {
    const s=add("Compare the paired held-out decisions","Eligible one-second cohorts share the same labels and transition exclusions",
      "Source: data/evaluation-summary.json; metrics recomputed from all 50 held-out trials",
      ["Read precision together with prevalence; do not treat cohort counts as independent repeated experiments.","The native chart and confusion table use the same recomputed counts."]);
    bars(s,["Precision","Recall","F1"],[{name:"Rate-only",values:["precision","recall","F1"].map(k=>d.metrics.rate[k])},
      {name:"Handshake-aware",values:["precision","recall","F1"].map(k=>d.metrics.handshake[k])}],
      {left:72,top:215,width:710,height:350,percent:true,max:1.12,source:"data/evaluation-summary.json. Numeric fractions; pooled eligible cohorts from 50 trials. Both rules share labels."});
    const rows=[["Rule","TP / FN","FPR"],...[["rate","Rate-only"],["handshake","Enhanced"]].map(([k,n])=>[n,`${d.metrics[k].TP} / ${d.metrics[k].FN}`,p(d.metrics[k].FPR)])];
    table(s,rows,{left:825,top:245,width:383,height:230,widths:[145,145,93],size:16});
    text(s,"Prevalence",`Attack prevalence: ${p(d.dataset.attack_prevalence)}`,825,510,383,80,18,C.gray);
  }
  {
    const s=add("Condition-level recall exposes mixed-traffic losses","Five repeated trials per attack condition, with distinct SYN-generator seeds",
      "Source: data/condition-summary.json; pooled recall per condition (five repetitions each)",
      ["The chart pools each condition's confusion counts; the report also shows repetition ranges.","Completed legitimate traffic can dilute the unresolved fraction. Check measured results rather than assuming an alert."]);
    const a=d.conditions.filter(r=>r.syn_rate>0);
    bars(s,a.map(r=>r.pattern+"\n"+r.syn_rate+" SYN/s"),[
      {name:"Rate-only",values:a.map(r=>r.rate.recall)},
      {name:"Handshake-aware",values:a.map(r=>r.handshake.recall)}],
      {height:350,percent:true,max:1.12,source:"data/condition-summary.json. Pooled eligible-cohort recall for six attack conditions, five repetitions each; numeric fractions."});
    text(s,"Dilution example","Dilution example: 50 unresolved + 102 completed starts/s gives U ≈ 0.33",72,580,1136,55,20,C.gray);
  }
  {
    const s=add("Live delay must be read with episode misses","Actual alert emission minus actual generator onset; detected episodes only in the delay bars",
      "Source: data/presentation-data.json, episodes; underlying live-events.jsonl and attack-summary.json",
      ["Offline availability is not substituted for measured live delay.","A missed episode receives no artificial latency. Read both miss totals."]);
    bars(s,["Rate-only","Handshake-aware"],[
      {name:"Median delay (s)",values:[d.episodes.rate.median_seconds,d.episodes.handshake.median_seconds]},
      {name:"Maximum delay (s)",values:[d.episodes.rate.max_seconds,d.episodes.handshake.max_seconds]}],
      {left:72,width:760,height:355,source:"data/presentation-data.json, episodes. Delay statistics in seconds among detected episodes only; actual emitted_at minus generator first_syn_sent."});
    text(s,"Panel heading misses","Episodes missed",900,245,308,55,23,C.ink,true);
    text(s,"Rate misses",`Rate-only: ${d.episodes.rate.missed} / ${d.episodes.rate.total}`,900,330,308,65,22,C.gray);
    text(s,"Aware misses",`Enhanced: ${d.episodes.handshake.missed} / ${d.episodes.handshake.total}`,900,415,308,65,22,C.blue);
  }
  {
    const s=add("Observation has measurable resource and timing costs","Three matched capture-only controls and fixed-threshold replay at alternative horizons",
      "Sources: data/overhead-summary.json; data/sensitivity-summary.json",
      ["CPU is process CPU seconds, not wall time. RSS is peak resident memory.","Pairs share workload seeds; shared-host noise prevents broad causal claims.","Sensitivity replays existing captures and does not retune the frozen model."]);
    const pairs=d.overhead.pairs,cats=pairs.map(r=>r.pattern+" "+r.syn_rate);
    bars(s,cats,[{name:"Capture only (CPU s)",values:pairs.map(r=>r.off.cpu_seconds)},
      {name:"Detection (CPU s)",values:pairs.map(r=>r.on.cpu_seconds)}],
      {left:72,top:205,width:545,height:265,source:"data/overhead-summary.json, pairs. Observer process CPU seconds; matched seeds and workload schedules."});
    bars(s,cats,[{name:"Capture only (MiB)",values:pairs.map(r=>r.off.max_rss_kib/1024)},
      {name:"Detection (MiB)",values:pairs.map(r=>r.on.max_rss_kib/1024)}],
      {left:663,top:205,width:545,height:265,source:"data/overhead-summary.json, pairs. Peak observer RSS in MiB, converted from KiB by division by 1024."});
    table(s,[["Horizon","Enhanced recall","Enhanced FPR"],...[1,2,5].map(h=>{
      const v=h===2?d.metrics:d.sensitivity.horizons[String(h)];return[h+" s",p(v.handshake.recall),p(v.handshake.FPR)];})],
      {top:505,height:130,widths:[300,418,418],size:16});
  }
  {
    const s=add("Native assessment checks four independent objectives","The grader replays packet evidence and overwrites a supplied PASS report",
      "Sources: data/native-assessment.json; instr_config/validate_evidence.py; tests/test_assessment.py",
      ["Inspect each native goal; exit zero alone is not proof.","Checks validate educational artifacts, not privileged-user tamper resistance."]);
    const labels={reachability_verified:"Ordinary HTTP + wire completion",attack_reproduced:"SYN-ACKs + unresolved attempts",
      detection_verified:"Independent attack + bounded live delay",benign_discrimination:"Legitimate burst + low false positives"};
    table(s,[["Objective","Observed native result"],...Object.entries(d.assessment.goals).map(([k,v])=>[labels[k]??k,v?"PASS":"FAIL"])],
      {height:330,widths:[870,266],size:21});
    text(s,"Unit tests",`${d.tests_run} source tests passed; malformed and missing evidence fail closed`,72,585,1136,50,20,C.blue);
  }
  {
    const s=add("A defense demonstration remains a scoped experiment","An explicit operator-selected SYN block follows the live alert and is removed afterward",
      "Sources: data/demonstration-summary.json; tests/run_demonstration.py; docs/technical-report.tex",
      ["Demonstrate normal forwarding only. The impairment relay bypasses the kernel FORWARD chain.","The aggregate detector does not identify the source automatically.","Conclude with finite-horizon ambiguity, completed-traffic dilution and single-host scope."]);
    box(s,"Blocked traffic",`${d.demo.blocked_syn_packets} SYN packets blocked`,72,220,550,110,C.pale,27);
    box(s,"Continuing service",`${d.demo.benign.successful} / ${d.demo.benign.requests} HTTP operations succeeded`,658,220,550,110,C.light,25);
    text(s,"Panel heading limits","Interpretation limits",72,385,1136,50,25,C.ink,true);
    text(s,"Limit details","Finite horizon can confuse delay with unresolved attempts\nCompleted traffic can dilute an aggregate anomaly\nOne shared-kernel host does not establish universal thresholds",72,460,1136,160,23,C.gray);
  }
}
const stage=path.join(ROOT,"tmp/presentation",preview?(chartProbe?"chart-probe-v2":"methods"):"final-build-v3");
await fs.mkdir(stage,{recursive:true});
for(let i=0;i<slides.length;i++){
  const blob=await deck.export({slide:slides[i],format:"png",scale:1});
  await fs.writeFile(path.join(stage,`slide-${i+1}.png`),new Uint8Array(await blob.arrayBuffer()));
}
await (await PresentationFile.exportPptx(deck)).save(path.join(stage,"candidate.pptx"));
await fs.writeFile(path.join(stage,"build.json"),JSON.stringify({slides:slides.length,font:family,tableOwners:[...new Set(tableOwners)],
  chartOwners:[...new Set(chartOwners)],chartSources},null,2));
console.log(JSON.stringify({slides:slides.length,font:family,stage,preview}));
