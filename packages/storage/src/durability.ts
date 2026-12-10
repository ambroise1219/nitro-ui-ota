import { constants } from "node:fs";
import { chmod, open } from "node:fs/promises";

/** Make a completed temporary file read-only and flush its contents before publication. */
export async function makeReadOnlyAndSyncFile(filePath: string): Promise<void> {
  const handle = await open(filePath, constants.O_RDWR | constants.O_NOFOLLOW);
  try {
    await chmod(filePath, 0o444);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

/** Flush a directory entry where the underlying filesystem supports directory fsync. */
export async function syncDirectory(directoryPath: string): Promise<void> {
  let handle;
  try {
    handle = await open(directoryPath, constants.O_RDONLY | constants.O_DIRECTORY);
  } catch (error) {
    if (isUnsupportedDirectorySync(error)) return;
    throw error;
  }

  try {
    await handle.sync();
  } catch (error) {
    if (isUnsupportedDirectorySync(error)) return;
    throw error;
  } finally {
    await handle.close();
  }
}

function isUnsupportedDirectorySync(error: unknown): boolean {
  if (typeof error !== "object" || error === null || !("code" in error)) return false;
  return ["EINVAL", "ENOTSUP", "EOPNOTSUPP", "EBADF", "EISDIR"].includes(String(error.code));
}
