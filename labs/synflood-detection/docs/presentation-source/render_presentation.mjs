import fs from "node:fs/promises";
import path from "node:path";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
const modules=process.env.OAI_NODE_MODULES;
if(!modules)throw new Error("Set OAI_NODE_MODULES");
process.env.RUNTIME_NODE_MODULES ??= modules;
const require=createRequire(pathToFileURL(path.join(modules,".resolver.cjs")));
const {PresentationFile,FileBlob}=await import(pathToFileURL(require.resolve("@oai/artifact-tool")));
const [source,output]=process.argv.slice(2);
if(!source||!output)throw new Error("Supply the final PPTX and a private preview directory");
const deck=await PresentationFile.importPptx(await FileBlob.load(path.resolve(source)));
await fs.mkdir(output,{recursive:true});
for(let i=0;i<deck.slides.items.length;i++){
  const blob=await deck.export({slide:deck.slides.items[i],format:"png",scale:1});
  await fs.writeFile(path.join(output,`slide-${i+1}.png`),new Uint8Array(await blob.arrayBuffer()));
}
console.log(JSON.stringify({rendered:deck.slides.items.length,source,output}));
