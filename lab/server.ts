import 'reflect-metadata'
import express from 'express'
import multer from 'multer'
import axios from 'axios'
import { CdnService } from './cdn.service'

const app = express()
// Lab-only: serve /app so files written outside /tmp become web-accessible.
// Demonstrates real-world impact of arbitrary write in the Swetrix API.
// Not part of production Swetrix — see report/slides for transparency note.
app.use(express.static('/app'))
const upload = multer({ storage: multer.memoryStorage() })

const PORT = Number(process.env.PORT || 8080)
const LAB_VERSION = process.env.LAB_VERSION || 'unknown'

// ── Lab-only control: toggle simulated CDN outage ────────────────
// Only used to preserve the attacker-written file for forensic display.
// Not part of the Swetrix bug; purely a demo harness convenience.
let cdnFailMode = process.env.CDN_FAIL === '1'
app.post('/lab/cdn-fail', (req, res) => {
  cdnFailMode = req.query.enabled === '1'
  res.json({ cdnFailMode })
})

// Mock local CDN endpoint so the lab works 100% offline
app.post('/mock-cdn/file', (_req, res) => {
  if (cdnFailMode) {
    return res.status(500).json({ error: 'Simulated CDN outage' })
  }
  res.json({ filename: `cdn-${Date.now()}.bin` })
})

// Instantiate the exact Swetrix CdnService class from the target commit
const mockHttpService: any = {
  axiosRef: axios.create({
    baseURL: `http://127.0.0.1:${PORT}/mock-cdn/`,
  }),
}
const mockConfigService: any = {
  get: (key: string) => (key === 'CDN_ACCESS_TOKEN' ? 'local-demo-token' : ''),
}
const cdnService = new CdnService(mockHttpService, mockConfigService)

app.get('/health', (_req, res) => {
  res.json({ status: 'ok', version: LAB_VERSION, port: PORT })
})

/**
 * Simulates the file upload path of POST /extensions (Swetrix Marketplace).
 * Uses `file.originalName` (as provided by nestjs-form-data in Swetrix).
 */
app.post('/extensions', upload.single('file'), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'Missing multipart field "file".' })
  }

  // Body field `filename` overrides originalname (bypasses multer normalization
  // of directory separators, which mirrors how nestjs-form-data exposes it in
  // the real Swetrix controller).
  const rawName = (req.body?.filename as string) || req.file.originalname
  const fileObj = { originalName: rawName, buffer: req.file.buffer }

  try {
    const result = await cdnService.uploadFile(fileObj)
    return res.status(200).json({
      version: LAB_VERSION,
      receivedOriginalName: rawName,
      cdnResult: result,
    })
  } catch (err: any) {
    return res.status(500).json({
      version: LAB_VERSION,
      receivedOriginalName: rawName,
      error: err?.message || 'Upload failed',
    })
  }
})

app.listen(PORT, '0.0.0.0', () => {
  console.log(`[${LAB_VERSION}] Swetrix CdnService lab listening on :${PORT}`)
})