/**
 * V8's string length cap, scaled down: preloaded (`node --import`) into a
 * process, it makes `TextDecoder.decode`, `Buffer.toString`, `fs.readFileSync`,
 * `fs.promises.readFile` and `JSON.parse` throw on more than `STRING_CAP_BYTES`
 * of text, as V8 refuses a string above 512 MiB. A test then proves, on a
 * document of a few MiB, that a reader neither decodes nor parses the document
 * as one string; a string built some other way escapes the cap.
 */
import { Buffer } from "node:buffer"
import fs from "node:fs"
import { syncBuiltinESMExports } from "node:module"

const cap = Number(process.env.STRING_CAP_BYTES)
if (!Number.isSafeInteger(cap) || cap <= 0) {
  throw new Error(`string-cap: STRING_CAP_BYTES must be a positive byte count, not '${process.env.STRING_CAP_BYTES}'`)
}

const refuse = (what, bytes) => {
  throw new RangeError(`string-cap: ${what} of ${bytes} bytes is over the ${cap}-byte cap`)
}

const decode = TextDecoder.prototype.decode
TextDecoder.prototype.decode = function (input, options) {
  if (input !== undefined && input.byteLength > cap) refuse("TextDecoder.decode", input.byteLength)
  return decode.call(this, input, options)
}

const toString = Buffer.prototype.toString
Buffer.prototype.toString = function (...args) {
  const start = Math.max(0, Number(args[1] ?? 0))
  const end = Math.min(this.length, Number(args[2] ?? this.length))
  if (end - start > cap) refuse("Buffer.toString", end - start)
  return toString.apply(this, args)
}

const capped = (what, text) => {
  if (typeof text === "string" && text.length > cap) refuse(what, text.length)
  return text
}

const readFileSync = fs.readFileSync
fs.readFileSync = function (...args) {
  return capped("fs.readFileSync", readFileSync.apply(this, args))
}

const readFile = fs.promises.readFile
fs.promises.readFile = async function (...args) {
  return capped("fs.promises.readFile", await readFile.apply(this, args))
}

const parse = JSON.parse
JSON.parse = function (text, reviver) {
  if (typeof text === "string" && text.length > cap) refuse("JSON.parse", text.length)
  return parse.call(this, text, reviver)
}

syncBuiltinESMExports()
