/*
 * Copy src/core.js to site/zeroproof-core.js.
 * src/core.js is the source. site/zeroproof-core.js is the exact browser copy.
 * Run this after changing src/core.js: npm run sync:core
 */
import { copyFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = path.join(root, "src", "core.js");
const target = path.join(root, "site", "zeroproof-core.js");
await copyFile(source, target);
console.log("Synced site/zeroproof-core.js from src/core.js");
