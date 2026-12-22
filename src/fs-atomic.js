import { randomBytes } from "node:crypto";
import { chmod, link, mkdir, rename, unlink, writeFile } from "node:fs/promises";
import path from "node:path";

/**
 * Write a UTF-8 file atomically: write a temp file in the same folder, set its
 * mode, then rename it into place. With overwrite: false the final link fails
 * with EEXIST when the target exists. The temp file is removed on failure.
 *
 * @param {string} filePath
 * @param {string} data
 * @param {{mode?: number, overwrite?: boolean}} [options]
 * @returns {Promise<string>} resolved path of the written file
 */
export async function writeFileAtomic(filePath, data, { mode = 0o644, overwrite = true } = {}) {
  const resolved = path.resolve(filePath);
  const directory = path.dirname(resolved);
  const tempPath = path.join(
    directory,
    "." + path.basename(resolved) + ".tmp-" + process.pid + "-" + randomBytes(6).toString("hex")
  );

  await mkdir(directory, { recursive: true });
  let tempExists = false;
  try {
    await writeFile(tempPath, data, { encoding: "utf8", mode, flag: "wx" });
    tempExists = true;
    await chmod(tempPath, mode);

    if (overwrite) {
      await rename(tempPath, resolved);
      tempExists = false;
    } else {
      await link(tempPath, resolved);
      await unlink(tempPath);
      tempExists = false;
    }
    return resolved;
  } catch (error) {
    if (tempExists) await unlink(tempPath).catch(() => {});
    throw error;
  }
}
