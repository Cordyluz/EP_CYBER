import 'reflect-metadata'
import { readFileSync } from 'fs'
import { createHash } from 'crypto'
import express from 'express'
import multer from 'multer'
import axios from 'axios'
import { CdnService } from './cdn.service'

const app = express()
const demoPayload = readFileSync('/app/expected-pwnd.js')
const demoPayloadSha256 = createHash('sha256').update(demoPayload).digest('hex')
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 1024 * 1024 },
  preservePath: true,
})

app.get('/', (_req, res, next) => {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; form-action 'self'; object-src 'none'; base-uri 'none'",
  )
  res.sendFile('/app/index.html', (error) => {
    if (error) next(error)
  })
})
app.get('/pwnd.js', (_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.type('application/javascript')
  res.sendFile('/app/pwnd.js', (error) => {
    if (error) next(error)
  })
})

const PORT = Number(process.env.PORT || 8080)
const LAB_VERSION = process.env.LAB_VERSION || 'unknown'

// Mock CDN: only the designated traversal-demo payload simulates a failure.
app.post('/mock-cdn/file', upload.single('file'), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'Missing multipart field "file".' })
  }
  if (req.file.buffer.equals(demoPayload)) {
    return res.status(500).json({ error: 'Simulated CDN failure for the demo payload.' })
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
  res.json({ status: 'ok', version: LAB_VERSION, port: PORT, demoPayloadSha256 })
})

/**
 * Simulates the file upload path of POST /extensions (Swetrix Marketplace).
 * Uses `file.originalName` (as provided by nestjs-form-data in Swetrix).
 */
app.post('/extensions', upload.single('file'), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'Missing multipart field "file".' })
  }

  const rawName = req.file.originalname
  const isDemoPayload = req.file.buffer.equals(demoPayload)
  const isTraversalDemo = rawName === '../app/pwnd.js' && isDemoPayload
  if (rawName === '../app/pwnd.js' && !isDemoPayload) {
    return res.status(400).json({ error: 'Select the bundled safe demonstration script.' })
  }
  if (isDemoPayload && !isTraversalDemo) {
    return res.status(400).json({ error: 'The demo script must use its fixed traversal filename.' })
  }
  if (!isTraversalDemo && (rawName.length === 0 || rawName === '.' || rawName === '..' || rawName.includes('/') || rawName.includes('\\'))) {
    return res.status(400).json({ error: 'Path separators are not allowed for ordinary uploads.' })
  }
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