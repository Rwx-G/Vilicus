/** The path the Gateway serves an image at: the build puts it there. */
declare module "*.svg" {
  const path: string;
  export default path;
}
