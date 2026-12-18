package io.otared.vpn.ui.qr

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import io.otared.core.diagnostics.ImportDiagnostics
import io.otared.vpn.R
import io.otared.vpn.ui.OtaredTypography
import java.util.concurrent.Executors

/** Decodes QR payloads from still images (gallery import), all 4 rotations. */
object QrImageDecoder {

    /** Loads a downscaled bitmap from a content URI; returns null when unreadable. */
    fun loadBitmap(context: android.content.Context, uri: Uri, maxDim: Int = 1440): Bitmap? = runCatching {
        val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
        var sample = 1
        while (opts.outWidth / sample > maxDim || opts.outHeight / sample > maxDim) sample *= 2
        val decode = BitmapFactory.Options().apply { inSampleSize = sample }
        context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, decode) }
    }.getOrNull()

    /**
     * Decodes a QR payload from a bitmap trying every 90° orientation.
     * ROTATION IS APPLIED TO THE BITMAP (Matrix), never to the zxing
     * BinaryBitmap: RGBLuminanceSource does not support 90° rotation and
     * BinaryBitmap.rotateCounterClockwise() threw UnsupportedOperationException
     * — the gallery import crashed the app on the second attempt (v2.4.0
     * crash buffer). Every attempt is individually guarded; this function
     * can never throw.
     */
    fun decode(bitmap: Bitmap): String? {
        val reader = MultiFormatReader().apply {
            setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true))
        }
        var current = bitmap
        repeat(4) { attempt ->
            runCatching {
                val w = current.width
                val h = current.height
                val pixels = IntArray(w * h)
                current.getPixels(pixels, 0, w, 0, 0, w, h)
                val source: com.google.zxing.LuminanceSource = RGBLuminanceSource(w, h, pixels)
                reader.decode(BinaryBitmap(HybridBinarizer(source))).text
            }.onSuccess { reader.reset(); return it }
                .onFailure { reader.reset() }
            if (attempt < 3) {
                runCatching {
                    val m = android.graphics.Matrix().apply { postRotate(90f) }
                    current = Bitmap.createBitmap(current, 0, 0, current.width, current.height, m, true)
                }
            }
        }
        return null
    }
}

/**
 * Real-time QR scanner (CameraX + zxing), presented as an EXCLUSIVE full-screen
 * dialog: an opaque layer — the underlying screen is never composited under
 * the camera and no header text can overlap (this was a real bug: the camera
 * preview used to render full-height beneath the WireGuard/OpenVPN screens).
 *
 * The camera is confined to a 3:4 rounded frame and is explicitly released
 * (unbindAll + executor shutdown) when the scanner leaves composition, so the
 * sensor is never left running behind other screens.
 *
 * Returns the decoded string through onResult and a launch() lambda.
 */
@Composable
fun QrScanLauncher(onResult: (String) -> Unit): () -> Unit {
    val context = LocalContext.current
    val hasPermission = remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        )
    }
    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        hasPermission.value = granted
    }

    var pendingResult: String? by remember { mutableStateOf(null) }
    var scanning by remember { mutableStateOf(false) }

    LaunchedEffect(pendingResult) {
        pendingResult?.let {
            scanning = false
            onResult(it)
            pendingResult = null
        }
    }

    fun launch() {
        if (!hasPermission.value) {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
        scanning = true
    }

    if (scanning) {
        Dialog(
            onDismissRequest = { scanning = false },
            properties = DialogProperties(usePlatformDefaultWidth = false),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .background(MaterialTheme.colorScheme.background)
                    .padding(16.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        stringResource(R.string.scan_qr),
                        style = OtaredTypography.title,
                        color = MaterialTheme.colorScheme.onBackground,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = { scanning = false }) { Text(stringResource(R.string.cancel)) }
                }
                Spacer(Modifier.height(12.dp))
                if (hasPermission.value) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .aspectRatio(3f / 4f)
                            .clip(RoundedCornerShape(20.dp))
                            .background(MaterialTheme.colorScheme.surface),
                        contentAlignment = Alignment.Center,
                    ) {
                        QrCameraPreview(
                            modifier = Modifier.fillMaxSize(),
                            onScanned = { pendingResult = it },
                        )
                    }
                    Spacer(Modifier.height(16.dp))
                    Text(
                        stringResource(R.string.scan_qr_hint),
                        style = OtaredTypography.label,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .aspectRatio(3f / 4f)
                            .clip(RoundedCornerShape(20.dp))
                            .background(MaterialTheme.colorScheme.surface),
                        contentAlignment = Alignment.Center,
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(
                                stringResource(R.string.camera_permission_needed),
                                style = OtaredTypography.body,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Spacer(Modifier.height(12.dp))
                            TextButton(onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) }) {
                                Text(stringResource(R.string.grant_permission))
                            }
                        }
                    }
                }
            }
        }
    }
    return ::launch
}

@Composable
private fun QrCameraPreview(modifier: Modifier = Modifier, onScanned: (String) -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val executor = remember { Executors.newSingleThreadExecutor() }
    // set BEFORE dispose ordering: camera init can complete after the dialog
    // was dismissed — binding then would feed frames to a shut-down executor
    // (RejectedExecutionException → crash). Guarded here.
    val disposed = remember { java.util.concurrent.atomic.AtomicBoolean(false) }
    val reader = remember {
        MultiFormatReader().apply {
            setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true))
        }
    }
    var cameraProvider by remember { mutableStateOf<ProcessCameraProvider?>(null) }

    // Release the camera AND the analysis executor when the scanner leaves the
    // composition (dialog dismissed / result decoded) — without this the
    // CameraX session stayed bound and the sensor kept running behind the app.
    DisposableEffect(Unit) {
        onDispose {
            disposed.set(true)
            runCatching { cameraProvider?.unbindAll() }
            runCatching { executor.shutdown() }
        }
    }

    AndroidView(
        modifier = modifier,
        factory = { ctx ->
            val previewView = PreviewView(ctx)
            val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
            cameraProviderFuture.addListener({
                runCatching {
                    if (disposed.get()) return@runCatching
                    val provider = cameraProviderFuture.get()
                    cameraProvider = provider
                    val preview = Preview.Builder().build().also {
                        it.setSurfaceProvider(previewView.surfaceProvider)
                    }
                    val analysis = ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()
                    analysis.setAnalyzer(executor) { imageProxy ->
                        if (disposed.get()) { imageProxy.close(); return@setAnalyzer }
                        val result = decodeFrame(reader, imageProxy)
                        imageProxy.close()
                        if (result != null) {
                            provider.unbindAll()
                            android.os.Handler(ctx.mainLooper).post { onScanned(result) }
                        }
                    }
                    provider.unbindAll()
                    provider.bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
                }.onFailure {
                    ImportDiagnostics.error("DECODE", "QR_CAMERA", "QR", it)
                }
            }, ContextCompat.getMainExecutor(ctx))
            previewView
        },
    )
}

/**
 * Decodes one camera frame trying all four 90° rotations — many devices
 * deliver rotated YUV frames and single-orientation decoding silently fails.
 */
private fun decodeFrame(reader: MultiFormatReader, image: ImageProxy): String? {
    return runCatching {
        val plane = image.planes[0]
        val data = plane.buffer.let { buf ->
            val bytes = ByteArray(buf.remaining())
            buf.get(bytes)
            bytes
        }
        var bitmap = BinaryBitmap(
            HybridBinarizer(
                PlanarYUVLuminanceSource(
                    data, plane.rowStride, image.height,
                    0, 0, image.width.coerceAtMost(plane.rowStride), image.height, false,
                ),
            ),
        )
        repeat(4) { attempt ->
            runCatching { reader.decode(bitmap) }
                .onSuccess { reader.reset(); return@runCatching it.text }
                .onFailure { reader.reset() }
            if (attempt < 3) bitmap = bitmap.rotateCounterClockwise()
        }
        null
    }.getOrNull()
}
