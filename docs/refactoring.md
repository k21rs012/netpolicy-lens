# 変更箇所と回帰確認

## APIと保存データ

`backend/app/main.py` はFastAPIの初期化、ヘルスチェック、ルーター登録を行います。入力・出力の変更は `api/`、取り込みやSnapshotの解決は `services/` を確認します。テストでDBを差し替える場合は `app.dependencies.store` を一時DBに向けます。`tests/conftest.py` はテストごとにキャッシュを分離します。

既存Snapshotの形式、DBスキーマ、APIのURLは維持しています。明示したSnapshotが存在しない場合、キャッシュ済みのMatrixも返しません。パーサーの出力を変更するときは既存Snapshotの読み込みとバックアップ復元も検証してください。

## 通信判定

- Ciscoのルール解釈・重複番号の診断・インターフェースへの適用は `parsers/cisco_acl.py`、静的経路・NATは `cisco_routing.py` にあります。
- VyOSの構文処理とNATモデル生成は `vyos_commands.py` と `vyos_nat.py`、FortiOSのブロック読取は `fortios_blocks.py` にあります。原文と行番号はTraceに残します。
- `services/matrix.py` の `validated_query` がMatrixとDiffの入力を検証します。`MatrixQuery.cells` が概要と経路評価を切り替えます。入口ACL単独の許可から経路全体の許可を推定しません。
- `AnalysisContext` は1回のMatrix評価でのみ共有します。選択されたSegmentのネットワークを初回のみ変換します。NAT後のアドレスやパケットごとの判定をSegment IDだけで再利用しないでください。

## 画面

`useAppData` で取得した機器一覧をMatrixにも渡します。検索・ページングは `useMatrix`、経路の入力・応答管理は `usePathAnalysis`、比較条件は `useSnapshotDiff`、ファイル選択・プレビューは `useConfigImport` で管理します。Pathは条件変更で結果を消し、Diffは適用済みの条件を維持します。

`styles.css` のimport順が既存の優先順位を保ちます。共通の色・余白・角丸・文字サイズは `styles/tokens.css`、ダークモードの上書きは `theme.css` で管理します。E2Eでは外部フォントの取得を停止し、同じOS・Chromiumで画面を比較します。

## 検証と計測

リポジトリ直下でPython環境を有効にして実行します。`--full` は全組み合わせを生成するため、台数を増やすとメモリ使用量も増えます。

```sh
python lab/validate.py --report /tmp/netpolicy-lab.json
python scripts/benchmark_matrix.py --devices 100 --full
```

`backend` で `python -m pytest -q`、`frontend` で `npm run build`、`npm run test:e2e`、`npm run test:integration` を実行します。`test_analysis_contract.py` は8構成の変更前後のPath、Matrixと設定差分を確認します。`test_lab_acceptance.py` では保存と復元、記録済みのRouterOS通信結果も確認します。

100台・200セグメントの合成構成で、変更前（0eafc95）と変更後を同じ端末のPython 3.12で各3回測定した中央値です。

| 項目 | 変更前 | 変更後 |
|---|---:|---:|
| 設定概要 625セル | 1.9 ms | 1.0 ms |
| TCP/443 625セル | 48.4 ms | 38.0 ms |
| 設定概要 40,000セル | 116.2 ms | 78.4 ms |
| TCP/443 40,000セル | 2.9441 s | 2.3467 s |
| プロセス全体の最大常駐メモリ | 176.3 MiB | 156.2 MiB |

計測にはHTTP転送・SQLite読込・画面描画は含まれません。最大常駐メモリは各操作終了時点までのプロセス累積ピークです。合成構成は機器間に隣接がなく、一致するポリシーが少ないため、複雑なNATやECMP構成の所要時間は別途測定してください。
