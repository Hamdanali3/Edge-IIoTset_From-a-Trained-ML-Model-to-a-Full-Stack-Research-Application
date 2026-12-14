<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');

$allowedOrigins = ['http://localhost:4200', 'http://127.0.0.1:4200'];
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($origin, $allowedOrigins, true)) {
    header("Access-Control-Allow-Origin: $origin");
}
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$method = $_SERVER['REQUEST_METHOD'];

$baseDir = __DIR__;
$configPath = $baseDir . '/config/model_meta.json';

if (!file_exists($configPath)) {
    http_response_code(500);
    echo json_encode(['error' => 'Model metadata not found']);
    exit;
}

$meta = json_decode(file_get_contents($configPath), true);
$features = $meta['features'];
$classNames = $meta['class_names'];
$task = $meta['task'];

switch (true) {
    case $uri === '/' && $method === 'GET':
        handleIndex($features, $classNames);
        break;

    case $uri === '/health' && $method === 'GET':
        handleHealth($features, $task, $classNames);
        break;

    case $uri === '/predict' && $method === 'GET':
        handlePredictDemo($baseDir);
        break;

    case $uri === '/predict' && $method === 'POST':
        handlePredictPost($baseDir, $features, $classNames, $task);
        break;

    case $uri === '/download-paper' && $method === 'GET':
        handleDownloadPaper($baseDir);
        break;

    default:
        http_response_code(404);
        echo json_encode(['error' => 'Not found']);
}

function handleIndex(array $features, array $classNames): void
{
    $featureCount = count($features);
    $classCount = count($classNames);
    $classList = implode(', ', $classNames);

    header('Content-Type: text/html; charset=utf-8');
    echo <<<HTML
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Edge-IIoTset PHP Inference API — Online</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 820px; margin: 2rem auto; padding: 0 1.25rem; color: #0f172a; background: #f8fafc; }
    .card { background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 1.5rem; box-shadow: 0 1px 3px rgba(0,0,0,0.05); }
    .badge { display: inline-block; background: #dcfce7; color: #166534; font-weight: 700; padding: 0.25rem 0.75rem; border-radius: 999px; font-size: 0.85rem; }
    .btn { display: inline-block; margin-top: 0.75rem; background: #16a34a; color: #fff; padding: 0.6rem 1.1rem; border-radius: 8px; font-weight: 700; text-decoration: none; }
    code { background: #f1f5f9; padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.9rem; }
    a { color: #1d4ed8; font-weight: 600; text-decoration: none; }
    a:hover { text-decoration: underline; }
    ul { line-height: 1.8; }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">● PHP REST API ONLINE (PORT 5050)</span>
    <h1>Edge-IIoTset 15-Class Intrusion Detection API</h1>
    <p>The trained <strong>Leakage-Sanitized + PP-PSFE XGBoost Pipeline</strong> (<code>96.49%</code> Test Accuracy, <code>0.9618</code> Macro-F1) is loaded and ready for inference.</p>
    <ul>
      <li><strong>Input Schema:</strong> <code>{$featureCount}</code> features (38 sanitized protocol fields + 24 PP-PSFE structural features)</li>
      <li><strong>Target Classes ({$classCount}):</strong> <code>{$classList}</code></li>
      <li><strong>Health Check Endpoint (GET):</strong> <a href="/health"><code>http://127.0.0.1:5050/health</code></a></li>
      <li><strong>Prediction Endpoint (GET Demo / POST JSON):</strong> <a href="/predict"><code>http://127.0.0.1:5050/predict</code></a></li>
      <li><strong>Interactive Angular 22 Research Dashboard:</strong> <a href="http://localhost:4200"><code>http://localhost:4200</code></a></li>
      <li><strong>IEEE Research Paper (PDF • 450 DPI):</strong> <a href="/download-paper"><code>http://127.0.0.1:5050/download-paper</code></a></li>
    </ul>
    <a class="btn" href="/download-paper">⬇ Download IEEE Research Paper (PDF • 450 DPI)</a>
  </div>
</body>
</html>
HTML;
}

function handleHealth(array $features, string $task, array $classNames): void
{
    echo json_encode([
        'status'   => 'ok',
        'features' => count($features),
        'task'     => $task,
        'classes'  => $classNames,
    ]);
}

function handlePredictDemo(string $baseDir): void
{
    $script = $baseDir . '/ml/predict_samples.py';
    $modelPath = realpath($baseDir . '/../backend/models/model_bundle.joblib');
    $csvPath = realpath($baseDir . '/../data/sample_inputs.csv');

    $python = PHP_OS_FAMILY === 'Windows' ? 'python' : 'python3';
    $cmd = sprintf(
        '%s -I %s --model %s --csv %s 2>&1',
        $python,
        escapeshellarg($script),
        escapeshellarg($modelPath),
        escapeshellarg($csvPath)
    );
    $output = shell_exec($cmd);
    $result = json_decode($output, true);

    if (!$result || !isset($result['predictions'])) {
        http_response_code(500);
        echo json_encode(['error' => 'Prediction engine failed', 'detail' => $output]);
        return;
    }

    $scenarioNames = [
        'Sample #1: Normal Telemetry',
        'Sample #2: DDoS_TCP Flood',
        'Sample #3: SQL_injection Exploit',
        'Sample #4: Ransomware C2 Flow',
    ];

    $rowsHtml = '';
    foreach ($result['predictions'] as $i => $pred) {
        $label = $pred['label'];
        $conf = $pred['confidence'] * 100.0;
        $pIdx = $pred['class_index'];
        $badgeBg = $label === 'Normal' ? '#dcfce7' : '#fee2e2';
        $badgeFg = $label === 'Normal' ? '#166534' : '#991b1b';
        $verdict = $label === 'Normal' ? 'SAFE (NORMAL)' : "ATTACK DETECTED: {$label}";
        $scenario = $scenarioNames[$i] ?? "Sample #" . ($i + 1);
        $confFmt = number_format($conf, 4);

        $rowsHtml .= <<<ROW
        <tr>
          <td><strong>{$scenario}</strong></td>
          <td><span style="background:{$badgeBg};color:{$badgeFg};padding:3px 10px;border-radius:999px;font-weight:700;font-size:0.82rem;">{$verdict}</span></td>
          <td><code>Class #{$pIdx} ({$label})</code></td>
          <td><strong>{$confFmt}%</strong></td>
        </tr>
ROW;
    }

    header('Content-Type: text/html; charset=utf-8');
    echo <<<HTML
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>POST /predict Endpoint — Live Model Inference Verification</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1.25rem; color: #0f172a; background: #f8fafc; }
    .card { background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 1.5rem; box-shadow: 0 1px 3px rgba(0,0,0,0.05); margin-bottom: 1.25rem; }
    .badge { display: inline-block; background: #dbeafe; color: #1e40af; font-weight: 700; padding: 0.25rem 0.75rem; border-radius: 999px; font-size: 0.82rem; }
    table { width: 100%; border-collapse: collapse; margin-top: 1rem; font-size: 0.92rem; }
    th, td { padding: 0.65rem 0.75rem; text-align: left; border-bottom: 1px solid #e2e8f0; }
    th { background: #f1f5f9; }
    code { background: #f1f5f9; padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.88rem; }
    a.btn { display: inline-block; margin-top: 1rem; background: #1d4ed8; color: #fff; padding: 0.6rem 1.15rem; border-radius: 8px; font-weight: 700; text-decoration: none; }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">● /predict ENDPOINT ACTIVE (POST JSON &amp; GET DEMO) — PHP Backend</span>
    <h1>Edge-IIoTset XGBoost Inference Endpoint (<code>/predict</code>)</h1>
    <p>
      <strong>How this endpoint works:</strong> In normal operation, the Angular 22 frontend (<code>http://localhost:4200</code>) or API test script sends an
      <strong>HTTP POST</strong> request containing a 62-feature JSON packet to <code>http://127.0.0.1:5050/predict</code>.
      Because opening a URL in a browser address bar sends an <strong>HTTP GET</strong> request, this page automatically executes live predictions on the 4 held-out test flows from <code>data/sample_inputs.csv</code> so you can verify the model directly in your browser:
    </p>
    <table>
      <thead>
        <tr>
          <th>Test Packet Scenario</th>
          <th>Security Verdict</th>
          <th>Predicted Class</th>
          <th>XGBoost Confidence</th>
        </tr>
      </thead>
      <tbody>{$rowsHtml}</tbody>
    </table>
    <a class="btn" href="http://localhost:4200">Open Interactive Angular 22 Dashboard (http://localhost:4200) →</a>
  </div>
</body>
</html>
HTML;
}

function handlePredictPost(string $baseDir, array $features, array $classNames, string $task): void
{
    $rawBody = file_get_contents('php://input');
    $data = json_decode($rawBody, true);

    if (!is_array($data)) {
        http_response_code(400);
        echo json_encode(['error' => 'Expected a JSON object']);
        return;
    }

    $missing = array_values(array_diff($features, array_keys($data)));
    $extra = array_values(array_diff(array_keys($data), $features));

    if (!empty($missing) || !empty($extra)) {
        http_response_code(400);
        echo json_encode([
            'error'   => 'Input schema mismatch',
            'missing' => $missing,
            'extra'   => $extra,
        ]);
        return;
    }

    $tmpFile = tempnam(sys_get_temp_dir(), 'predict_');
    file_put_contents($tmpFile, json_encode($data));

    $script = $baseDir . '/ml/predict_single.py';
    $modelPath = realpath($baseDir . '/../backend/models/model_bundle.joblib');

    $python = PHP_OS_FAMILY === 'Windows' ? 'python' : 'python3';
    $cmd = sprintf(
        '%s -I %s --model %s --input %s 2>&1',
        $python,
        escapeshellarg($script),
        escapeshellarg($modelPath),
        escapeshellarg($tmpFile)
    );
    $output = shell_exec($cmd);
    unlink($tmpFile);

    $result = json_decode($output, true);

    if (!$result || isset($result['error'])) {
        http_response_code(500);
        echo json_encode(['error' => 'Prediction processing failed', 'detail' => $output]);
        return;
    }

    echo json_encode($result);
}

function handleDownloadPaper(string $baseDir): void
{
    $pdfPath = realpath($baseDir . '/../docs/IEEE_Research_Paper_Hamdan_Ali_233120.pdf');
    if (!$pdfPath || !file_exists($pdfPath)) {
        http_response_code(404);
        echo json_encode(['error' => 'Research paper PDF not found']);
        return;
    }

    header('Content-Type: application/pdf');
    header('Content-Disposition: attachment; filename="IEEE_Research_Paper_Hamdan_Ali_233120.pdf"');
    header('Content-Length: ' . filesize($pdfPath));
    readfile($pdfPath);
}
