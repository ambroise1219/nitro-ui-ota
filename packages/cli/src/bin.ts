#!/usr/bin/env node
import { createDefaultRuntime, runCli } from "./cli.js";

const exitCode = await runCli(process.argv.slice(2), createDefaultRuntime());
process.exitCode = exitCode;
