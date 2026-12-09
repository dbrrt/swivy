/** Path from the site root, prefixed with the GitHub Pages base. */
export function url(path = ""): string {
  const base = import.meta.env.BASE_URL;
  if (path.startsWith("#")) return `${base}${path}`;
  const cleaned = path.replace(/^\//, "");
  return cleaned ? `${base}${cleaned}` : base;
}

export function isCurrent(pathname: string, path = ""): boolean {
  const here = pathname.replace(/\/+$/, "") || "/";
  const there = url(path).replace(/\/+$/, "") || "/";
  return here === there;
}
