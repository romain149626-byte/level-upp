
const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 10000;
const PUBLIC_DIR = path.join(__dirname, "public");
const INDEX_FILE = path.join(PUBLIC_DIR, "index.html");

const mimeTypes = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".webp": "image/webp",
  ".woff": "font/woff",
  ".woff2": "font/woff2"
};

const server = http.createServer((req, res) => {
  if (req.url === "/health") {
    res.writeHead(200, { "Content-Type": "text/plain" });
    return res.end("LEVEL UP fonctionne !");
  }

  let pathname;

  try {
    pathname = decodeURIComponent(
      new URL(req.url, "http://localhost").pathname
    );
  } catch {
    res.writeHead(400);
    return res.end("Adresse invalide");
  }

  let filePath = path.resolve(PUBLIC_DIR, "." + pathname);

  if (!filePath.startsWith(PUBLIC_DIR + path.sep) &&
      filePath !== INDEX_FILE) {
    res.writeHead(403);
    return res.end("Accès interdit");
  }

  if (pathname === "/") {
    filePath = INDEX_FILE;
  }

  fs.stat(filePath, (err, stats) => {
    if (!err && stats.isDirectory()) {
      filePath = path.join(filePath, "index.html");
    }

    fs.readFile(filePath, (error, data) => {
      if (!error) {
        const type =
          mimeTypes[path.extname(filePath).toLowerCase()] ||
          "application/octet-stream";

        res.writeHead(200, { "Content-Type": type });
        return res.end(data);
      }

      if (!path.extname(pathname) && fs.existsSync(INDEX_FILE)) {
        return fs.readFile(INDEX_FILE, (indexError, indexData) => {
          if (indexError) {
            res.writeHead(500);
            return res.end("Erreur de chargement");
          }

          res.writeHead(200, {
            "Content-Type": "text/html; charset=utf-8"
          });
          res.end(indexData);
        });
      }

      res.writeHead(404, {
        "Content-Type": "text/plain; charset=utf-8"
      });
      res.end("Fichier introuvable : " + pathname);
    });
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log("LEVEL UP lancé sur le port " + PORT);
});
