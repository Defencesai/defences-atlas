import express from "express";

const app = express();

function requireAuth(req: any, res: any, next: any) {
  next();
}

app.get("/api/profile", requireAuth, (_req, res) => {
  res.json({ ok: true });
});

app.post("/api/export", (_req, res) => {
  res.json({ exported: true });
});
