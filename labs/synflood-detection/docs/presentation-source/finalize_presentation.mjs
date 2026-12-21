import fs from "node:fs/promises";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
const CODE=path.dirname(fileURLToPath(import.meta.url));
const ROOT=path.basename(CODE)==="presentation-source" ? path.join(path.resolve(CODE,"../.."),"docs/.build/presentation-work") : path.resolve(CODE,"..");
const SKILL=process.env.OAI_PRESENTATION_SKILL_DIR;
const PYTHON=process.env.OAI_RUNTIME_PYTHON;
process.env.RUNTIME_NODE_MODULES ??= process.env.OAI_NODE_MODULES;
if(!SKILL||!PYTHON)throw new Error("Set presentation skill and bundled Python environment paths");
const {finalizePresentation}=await import(pathToFileURL(path.join(SKILL,"container_tools/artifact_tool_utils.mjs")));
const probe=process.argv.includes("--probe");
const stage=path.join(ROOT,"tmp/presentation",probe?"chart-probe-v2":"final-build-v3");
const build=JSON.parse(await fs.readFile(path.join(stage,"build.json"),"utf8"));
const candidate=path.join(stage,"candidate.pptx");
const result=spawnSync(PYTHON,["-c",`import json,sys,zipfile,re\nwith zipfile.ZipFile(sys.argv[1]) as z:\n print(json.dumps(sorted([n for n in z.namelist() if re.search(r'/charts/chart[0-9]+[.]xml$',n)],key=lambda n:int(re.search(r'chart([0-9]+)',n).group(1)))))`,candidate],{encoding:"utf8"});
if(result.status!==0)throw new Error(result.stderr);
const parts=JSON.parse(result.stdout);
if(parts.length!==build.chartSources.length)throw new Error("Actual chart/source count mismatch");
const chartSources=Object.fromEntries(parts.map((p,i)=>[p,build.chartSources[i]]));
const authored=path.join(stage,`candidate-with-sources-${Date.now()}.pptx`);
const sourced=spawnSync(PYTHON,[path.join(CODE,"insert_chart_sources.py"),candidate,authored,path.join(stage,"build.json")],{encoding:"utf8"});
if(sourced.status!==0)throw new Error(sourced.stderr||sourced.stdout);
const out=probe?path.join(stage,"validated"):path.join(ROOT,"output/presentation");await fs.mkdir(out,{recursive:true});
const finalPath=path.join(out,probe?"validated-chart-probe.pptx":(process.env.SYNFLOOD_PPTX_NAME??"SYN-Flood-Detection.pptx"));
const receipt=await finalizePresentation({workspaceDir:ROOT,candidatePath:authored,finalPath,
  pythonExecutable:PYTHON,
  integrityValidatorPath:path.join(SKILL,"container_tools/inspect_presentation_package_integrity.py"),
  layoutValidatorPath:path.join(SKILL,"container_tools/inspect_presentation_layout_geometry.py"),
  layoutArgs:["--expected-slide-size-emu","12192000,6858000","--validate-bullet-geometry",
    ...build.tableOwners.flatMap(n=>["--require-native-table-slide",String(n)])],
  requiredNativeTableOwnerSlides:build.tableOwners,requiredNativeChartOwnerSlides:build.chartOwners,
  fontPolicy:{basis:"design",families:[build.font]},verifyArtifactToolImport:true,
  receiptPath:path.join(stage,"validation.json")});
console.log(JSON.stringify({finalPath,validated:true}));
