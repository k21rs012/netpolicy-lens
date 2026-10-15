# IPv6・ECMP実通信検証（2026-10-15）

## 対象と結果

RouterOS CHR 7.23.7を4台起動し、独立した2経路を持つIPv4/IPv6ネットワークで実際のTCPパケットを転送した。変更前は両経路のHTTPSを許可し、変更後はchr2を通るHTTPSだけを拒否する。SSHは入口で拒否する。

8ケース、各32接続の計256接続について、観測した経路とNetPolicy Lensの経路別判定が一致した。beforeのHTTPSは各familyで32/32成立。afterは各familyで17/32成立、chr2経由15件は宛先未到達で実dropカウンタも15。SSHは変更前後とも各familyで0/32成立、入口dropカウンタ32。TCP成立は宛先SYN、送信元SYN-ACK、宛先ACKで確認した。

送信元IPを32種類変え、実際に両枝を通ることを検査した。17/15は今回の観測値であり分配率を保証しない。静的解析はハッシュ選択を再現せず、候補ごとの許可・拒否を返す。全体PARTIALが、片経路のみ拒否される実通信と整合することを確認した。

## 修正

- RouterOSのIPv6 address・route・filter・address-listを解析対象に追加。
- IPv4/IPv6のchainと同名address-listを分離し、IPv4 NATにfamilyを明示。
- 実exportで省略されるIPv6 addressの既定 /64を補完。
- disabledのaddress・routeを有効構成から除外。

## 再現と回帰確認

[ラボ手順](../lab/README.md) に再実行方法を記載。採取した8個のexport、入口の実経路表、接続ごとの結果を [証跡](../lab/evidence/routeros-ecmp/) に保存した。元fixtureとexportのSHA-256を照合して再取り込み、機器件数、Path、Matrix、Diff、バックアップ復元、全256接続の経路別判定を自動検証する。証跡の欠落・改変・矛盾を拒否する回帰テストも追加した。

ローカル確認:

- Backend: 446 passed
- 画面E2E: 38 passed
- 実APIブラウザ統合: 15 passed（8ラボ構成を含む）
- Frontend production build: 成功
- ラボAPI検証: 8構成と既存単一CHR証跡6ケース、新規ECMP証跡8ケース・256接続の照合に成功
- Import用ZIP: 16個と配布キットの生成に成功

通常CIでは保存済み証跡を再検証する。今回の実通信は別途QEMU上の本物のRouterOSで実行した。Dockerはnetwork none、特権なし、公開ポートなし。終了後の検証コンテナ削除も確認した。

## 範囲外・反映条件

他ベンダーOSの実通信、動的ルーティングの収束・障害切替、実ハードウェア・実配線、本番configの網羅性は未検証。既存アプリへのデプロイは実施していない。Parser修正を保存済みSnapshotへ適用するには元configの通常Importが必要で、バックアップ復元では再解析されない。
