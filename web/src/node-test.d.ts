declare module "node:fs" {
  export function readdirSync(dirPath: string): string[];
  export function readFileSync(filePath: string): Uint8Array;
  export function readFileSync(filePath: string, encoding: "utf8"): string;
  export function statSync(filePath: string): { size: number };
}

declare module "node:path" {
  export function resolve(...paths: string[]): string;
  export function join(...paths: string[]): string;
  export function dirname(filePath: string): string;
  const pathDefault: {
    resolve: typeof resolve;
    join: typeof join;
    dirname: typeof dirname;
  };
  export default pathDefault;
}

declare module "node:url" {
  export function fileURLToPath(url: string | URL): string;
}

declare module "node:zlib" {
  export function gzipSync(
    buf: Uint8Array | string,
    options?: { level?: number }
  ): Uint8Array;
}
