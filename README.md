# NetPolicy Lens

NetPolicy Lensは、複数のベンダーのネットワーク機器から取得した設定ファイル（config）を読み込み、セグメント間の通信がどのルールで許可・拒否されるかを調べるローカルWebアプリです。各機器の設定を共通の形式に変換し、複数の機器を通る経路、NATによる変換、等コストの経路候補（ECMP）を表示します。変更前後の設定を別々に保存すると、通信の判定がどう変わったかも比較できます。

判定の根拠は取り込んだ設定です。実機への接続や設定変更は行いません。実際の配線、稼働中の経路表、セッション、サービスの稼働状態は確認できません。設定だけでは判断できない場合は、[判定の意味](#判定の意味)で `PARTIAL` と `UNKNOWN` の違いを確認してください。

## 起動する

DockerとDocker Composeを使える環境で、リポジトリのルートから実行します。

```bash
docker compose up -d --build
```

[http://localhost:8080](http://localhost:8080) を開きます。手元に設定ファイルがなければ「サンプルで始める」を、手元の設定を調べるには「Config Import」を選びます。Composeは `127.0.0.1:8080` で接続を受け付けます。ブラウザからのAPIリクエストはフロントエンドのnginxを経由します。

取り込んだ設定と解析モデルは、名前付きボリューム `netpolicy-data` 内のSQLiteデータベース `/app/data/netpolicy.db` に保存します。次のコマンドで停止してもデータは残ります。

```bash
docker compose down
```

アプリの更新後は `docker compose up -d --build` を再実行します。起動時に保存済みの設定を再解析することはありません。**パーサーの修正を過去の設定に適用するには、元のconfigをもう一度取り込んでください。**

## 使い方

### 1. Configを取り込む

「Config Import」ではファイルを1つずつ選ぶほか、複数のファイル、フォルダ、ZIPをまとめて取り込めます。機器ごとに設定をテキストで貼り付けることもできます。

1. 設定を選択するか貼り付けて「検出プレビュー」を押します。
2. 機器ごとにNetwork OSを確認します。検出スコアが50%未満、または上位2候補の差が5ポイント以内のファイルは、表示された候補を参考にOSを選んでください。たとえばIOS 15.2の設定断片では、IOSとIOS-XEの両方が候補に残ることがあります。
3. 必要に応じてSiteを入力し、「Import」を押します。
4. デバイスの詳細や「Parser Debug」で、警告（Warning）、未対応の設定（Unsupported）、該当する設定行を確認します。一部のファイルで解析に失敗した場合は、ファイルごとの結果を確認してください。解析に成功した機器の設定は保存されます。

1回の取り込みで保存した構成を「Snapshot」と呼びます。画面上部の「解析対象Snapshot」で過去の構成を選ぶと、Matrix、Path、デバイス、ポリシー、Parser Debug、JSONの出力対象が切り替わります。ブラウザは選択したSnapshotを記憶し、再読み込みしても同じ構成を表示します。新たに設定を取り込んだりサンプルを作成したりすると、新しいSnapshotに切り替わります。

パーサーの更新後に新しい読み取り結果を確認するには、元のconfigを再取り込みしてください。保存済みのSnapshot内の解析モデルは自動更新されません。

「Snapshots」または「履歴を管理」から、名前やIDでの検索、名前の変更、削除ができます。名前を変更してもID、作成日時、保存済みの解析モデルは変わりません。[Snapshot Diff](#通信条件付きsnapshot-diff)では比較する2件を個別に選べます。

**削除を確定すると、Snapshotと一緒に保存したconfigも削除され、元に戻せません。** 選択中のSnapshotを削除すると、残っている最新の構成に切り替わります。最後の1件を削除すると、構成がない状態に戻ります。

### Snapshotのバックアップ・復元

「Snapshots」で保存したい履歴を選び、「バックアップ」を押すと、1件分の `.netpolicy.json` をダウンロードできます。ファイルには保存済みのconfigと共通の解析モデル（Canonical Model）、Snapshotの名前、元のID、作成日時、パーサーのバージョンが含まれます。

「バックアップから復元」でファイルを選び、「内容を確認」を押します。名前を確認し、必要に応じて変更してから「復元する」を押してください。復元したSnapshotには新しいIDと復元時の作成日時が付き、画面もそのSnapshotに切り替わります。同名のSnapshotがあっても上書きしません。

復元元の名前・日時・IDとパーサーのバージョンは残ります。復元時にconfigを再解析しないため、新しいパーサーで解析したい場合は「Config Import」を使ってください。

対応するバックアップ形式とCanonical schemaはともにバージョン1です。上限は1ファイル50 MiB、設定500件です。保存前にSHA-256でファイルの整合性を確認し、機器数、解析モデルの型・フィールド・IDなどを検証します。未知のバージョンや欠落したフィールドを推測で補うことはありません。検証に失敗した場合は保存せず、成功した場合は1トランザクションでデータベースに追加します。

バックアップには保存時にマスクした認証情報がそのまま入ります。書き出しと復元の際にも既知のパターンを再度マスクします。マスクした値は復元できません。ファイル自体は暗号化されていません。「Parser Debug」で出力するCanonical JSONは復元には使えません。自動バックアップと全履歴の一括復元には対応していません。

**以前のSnapshotで判定を見直す場合**は、元のconfigを再度取り込んでください。旧形式では、複数サービスのプロトコルとポートの対応や、読み飛ばした設定を復元できません。同じSnapshot内で機器IDが重複する場合は、既存のSnapshotでも読み込み時にSite・ホスト名・必要に応じてファイル名で機器を区別します。保存済みのデータは書き換えません。

### 2. ポリシーマトリクスで全体を見る

送信元と宛先のセグメント（Segment）の組み合わせを一覧で確認できます。セグメント名やサブネットで検索したり、Device、Site、Vendor、OS、Type（Zoneなど）、VLANで絞り込んだりできます。セルを選ぶと、判定理由と適用したルール（Rule trace）が表示されます。

複数サービスはプロトコル・送信元ポート・宛先ポートの組ごとに照合します。たとえばTCP/443とUDP/53を許可する設定で、UDP/443が許可されることはありません。送信元ポートを指定しないと判定が分かれる場合は、PathでSource portを入力してください。

| 通信条件 | Matrixに表示する内容 |
|---|---|
| ProtocolとPortが空で、IP familyが「自動」 | 設定ルールの概要。表示されたサービスが経路全体で許可されるとは限りません |
| Protocol・Port・IP familyのいずれかを指定 | Pathと同じ処理で経路、ポリシー、NAT、ECMPを評価した結果 |
| Protocolを空にしてPortまたはIP familyを指定 | TCP・UDP・SCTPを個別に評価した結果。判定が分かれた場合は `PARTIAL` |

設定ルールの概要でも、入口・出口のインターフェースやVLANが一致しないルールと、無効なルールを除外します。Zoneの一部だけに適用される場合やインターフェースリストを解決できない場合は、候補として表示します。

通信条件を指定したときは、セグメント全体を対象に、送信元ポートを指定しない新規通信として評価します。ポート範囲、`any`、ルールの順序、暗黙の拒否、ジャンプ先、解決できない条件も判定に含めます。Snapshot Diffでも、同じ条件で設定の概要と経路の判定を切り替えられます。

MatrixとSnapshot Diffでは、IP familyに「自動」（APIでは省略）、IPv4、IPv6を選べます。経路評価で「自動」のまま両方が候補に残る場合や、選んだIP familyのアドレスがセグメントにない場合は `UNKNOWN` です。ページの切り替え、検索、キャッシュの利用時も選択したIP familyを引き継ぎます。ICMPを調べるときはProtocolにIPv4なら `icmp`、IPv6なら `icmpv6` を指定してください。

PAN-OSで `application ssl` などのApp-ID条件がある場合、ポートだけではアプリケーションを識別できません。サービス条件に一致しても `PARTIAL` とし、理由を表示します。`application-default` で既知の標準ポートから外れる通信はそのルールに一致せず、後続のルールを評価します。

#### ACL・Policyを検索して経路を確認する

「ポリシー」は全ルールを、Matrixと「Topology / Path」の「設定上のACL・Policyを確認」は有効な `permit` を最初に表示します。「拒否」は有効な `deny` と `reject` が対象です。`jump`、`continue`、`restrict` などは「すべて」で確認できます。取り込んだデータに無効なルールが含まれる場合は「無効」に切り替えられます。

1. ACL名、インターフェース名、IP、ポート番号などで検索します。たとえば `198.51.100.42` は `198.51.100.0/24` に、`443` は `range 400-500` に一致します。ルール番号は `#10` のように指定します。
2. 「詳細条件」では送信元と宛先のIPやポートを分けて指定できます。IPv4・IPv6のCIDRや範囲は、指定した範囲と重なるルールが対象です。具体的なIPの検索では除外指定を、IP・ポートの検索では `any` を一致に含めません。任意の条件を探すときは、該当欄に `any` を入力します。
3. ファイル名を押して元の設定行を確認し、「Pathで確認」を押します。同じSnapshot内でルールと検索条件から特定できたセグメント、IP、ポートなどが入力されます。候補が複数ある場合は、調べたい値を指定してから「経路を解析」を押してください。

**設定に `permit` があっても、宛先まで通信できるとは限りません。** Pathでは先行ルールや適用方向、NATなどを含めて判定します。

Cisco IOS / IOS-XEのNAT用ACLは、検索欄に `NAT` と入力して探せます。「NAT対象の選択」と表示されたルールで「Pathで確認」を押すと、特定できる範囲で内側と外側のインターフェースが入ります。経路の詳細や条件付きMatrixの「NATの設定行」で、ACLの一致行とNATの定義を確認できます。

CiscoのDHCPインターフェースは「IP未確定」のセグメントとして残ります。ACLの番号が重複している場合は全行を残して警告し、適用順序を未確定として扱います。ACL名のない `permit` や `deny` の断片は別のACLに割り当てず、警告を表示します。過去のSnapshotにこれらの修正を反映するには元のconfigを再度取り込んでください。

### 3. Topology / Pathで特定の通信を調べる

「Source」で通信の入口、「Destination」で宛先のセグメントを選びます。IP family、Protocol、Portなどを指定し、「経路を解析」を押します。条件を変更すると前の結果が消えるので、もう一度「経路を解析」を押してください。

- Source IPやDestination IPを省略すると、その側のセグメントのアドレス範囲を評価します。送信元と宛先のIP familyは揃えてください。Destination IPは選択した宛先セグメント内のアドレスを指定します。
- Source port、接続状態、ICMP typeも指定できます。IPv4のping要求はtype 8、応答はtype 0です。IPv6に切り替えるとICMP typeの初期値は128になり、ICMPの解析には `icmpv6` を使います。
- `established` と `related` は実際のセッションを取得できないため、通常は `UNKNOWN` です。セッションがある前提で調べる場合は「既存セッションを仮定」を選びます。
- 経路上の機器ごとに、入口と出口、適用したポリシー、次の転送先、NAT変換前後の値、根拠となる設定行を確認できます。
- 経路が複数ある場合は候補ごとに判定します。候補を選ぶと、経路図で強調する箇所と機器ごとの判定・NATの結果が切り替わります。

Topologyの機器間リンクは設定内のサブネットの重なりから推定した接続（`INFERRED`）です。実際の配線は確認できません。

**別のルーター配下から届く通信**を調べるときは、パケットを受信するインターフェースをSourceに選び、元の送信元アドレスをSource IPに入力します。取り込んだセグメントに属さないIPv4・IPv6アドレスも使えます。入口にアドレスが設定されている場合は、その入口で使えるIP familyを選んでください。Sourceに「機器自身」を選んだ場合は、その機器のIPを指定します。

解析はパケットが入口まで届いたと仮定して始まります。未登録のルーターを通る経路や戻り通信は確認できません。APIから同じ条件で調べるには `source_mode=ingress` を指定します。省略時は `segment` となり、Source IPが送信元セグメントに属するかを検証します。

Cisco IOS / IOS-XEでは「入口ACLのみの判定（NAT前）」と「経路全体の判定」を分けて表示します。入口の受信ACLは、ルール順、明示的な拒否、暗黙の拒否、未対応の条件を考慮して評価します。NAT・VTY用の未適用の定義や送信方向のACLは対象外です。

経路やDHCPアドレスが未確定でも、入口の受信ACLだけは判定できる場合があります。番号の重複などで適用順序が分からない場合は `PARTIAL` です。入口で許可されても、NATや出口側、後続機器での処理が確定しなければ、経路全体の許可は確認できません。

### その他の画面

| 画面・操作 | 内容 |
|---|---|
| デバイス | Interface、VLAN、Zone、Route、Policy、NAT、Warning、Unsupportedの詳細 |
| ポリシー | 共通モデルへ変換したルールの一覧と絞り込み |
| Snapshot Diff | Protocol・Port・IP familyの指定による通信判定の差分と変更前後の根拠。Policy・Interface・VLAN・Zone・静的経路・NATの差分。新規ALLOWを優先表示 |
| Parser Debug | 解析モデルと診断情報の確認、マスク済みCanonical JSONのExport |
| 対応状況 | Parserごとの対応機能 |
| ヘッダーのテーマ切替 | ライト／ダーク切替。初回はOS設定に追従し、手動選択はブラウザに保存 |

サイドバーは開閉でき、狭い画面でも操作できます。

## 判定の意味

| 画面表示 | APIの値 | 読み方 |
|---|---|---|
| 許可 | `ALLOW` | 評価した経路とルールで指定した通信が許可されます |
| 拒否 | `DENY` | 適用されるポリシーが通信を拒否します |
| 部分的・未確定 | `PARTIAL` | 範囲や経路によって判定が分かれる、未評価の条件が残る、または探索が上限に達した状態です |
| 不明 | `UNKNOWN` | 経路・ポリシー・セッションなどの情報が足りず、判定できません |
| 経路なし | `NO_ROUTE` | 設定と推定した接続関係から宛先への経路を構成できません。ポリシーによる拒否とは区別します |
| 同一 | `SAME_SEGMENT` | 送信元と宛先が同じセグメントです。L2での到達性やサービスの稼働は確認できません |

条件を指定しないMatrixは設定ルールの概要です。特定の通信を確認するには、Matrixで条件を指定するか「Topology / Path」を使ってください。解決できないオブジェクトや未対応の条件を無条件の許可として扱うことはありません。

## 大規模構成の表示と解析

Matrixは送信元25件 × 宛先25件ずつ取得して表示します。送信元と宛先のページは別々に移動できます。セグメントの検索やDevice・Siteなどの絞り込みは、全セグメントを対象にしてからページに分けます。

判定結果の絞り込みと、画面上部の「許可」「拒否」「要確認」の集計は表示範囲が対象です。「要確認」は `UNKNOWN` の件数です。ページを取得中のときや取得に失敗したときは古いセルを表示しません。失敗した場合は再試行できます。

条件の変更やページの移動で不要になったMatrixのHTTPリクエストは、ブラウザ側で中断します。サーバーで開始済みの同期処理は続きます。「Parser Debug」用の全機器の設定は、その画面を開いたときに取得します。

`GET /api/matrix?limit=25` は最初の25×25件を返します。`source_ids` と `destination_ids` を繰り返し指定すると、各軸で最大50件まで選べます。ページ間で同じSnapshotを参照するには `snapshot_id` を指定してください。範囲を指定しない場合は、従来どおり全セルを返します。

レスポンスの `segments` は全セグメント、`cells` は指定範囲のセル、`window` は取得対象と全体のセル数を示します。`window.complete` は全セルを取得したかどうかを示す値です。経路の判定が確定したかどうかは示しません。

ページの応答はSnapshot ID、通信条件、対象範囲ごとにキャッシュします。新しいSnapshotに過去の結果を使い回すことはありません。キャッシュの上限はプロセスごとに8 MiB・32件で、最後に使用してから最も時間がたったものから削除します（LRU）。

条件付きMatrixでは、1回の解析でトポロジーと選択したセグメントのネットワーク情報を共有します。設定概要の表示にはポリシーの送信元索引を、隣接の判定にはアドレス範囲の走査を使います。既存のSnapshotでも利用できます。

合成構成での測定条件と結果は[性能検証記録](docs/scale-2026-10-04.md)と[リファクタリング前後の比較](docs/refactoring.md)を参照してください。同じ台数でも、経路やポリシー、重複するサブネットが多いほど解析に時間がかかります。

## 解析の対応範囲

### 経路・ECMP

直結経路と静的経路を最長プレフィックス一致とメトリックで比較し、同順位の候補を個別に評価します。同じ出口に複数の次の転送先（next-hop）がある場合や、出口が複数ある場合に対応します。next-hopの再帰的な解決、IPv6のスコープ付きnext-hop、VRF、`blackhole`・`reject`・`unreachable` も扱います。

`Null0`、`nullroute`、`gateway null`、`blackhole`、`nexthop discard` など、選択した経路が破棄を指示する場合は、該当ホップとPathに `NO_ROUTE` と破棄対象の宛先を表示します。たとえば `/24` のうち `/25` だけを破棄し、残りを許可する場合、セグメント全体の判定は `PARTIAL` です。

AOS-CX、EOS、AlliedWare Plusでは静的経路の末尾の距離を比較します。IOS、IOS-XE、NX-OS、AlliedWare Plus、VyOSでは距離255の経路を候補から外します。PAN-OSの `metric 255` は比較対象に残ります。

途中で経路が合流しても、適用したポリシーの履歴とNAT後の通信情報は経路ごとに保持します。待機経路は同順位のECMP候補に含めません。VyOSではnext-hopやインターフェースごとの `distance`、`disable`、`distance 255` を反映します。`distance` を省略した場合の比較値は通常1、FortiOSでは10です。

全候補の判定が同じならその判定を返し、結果が分かれた場合は `PARTIAL` を返します。ループや解決できないnext-hopも結果に残ります。探索の上限は128経路、2,048状態、32ホップです。next-hopの再帰的な解決にも回数と深さの上限があります。探索を打ち切ると `PARTIAL` を返し、未評価の候補があることを表示します。

宛先範囲の途中で有効な静的経路や直結サブネットが変わる場合は、宛先をIPv4またはIPv6のCIDRに分割して送信元から再評価します。Pathの候補経路と条件付きMatrixの詳細には、NAT前の宛先範囲と判定を表示します。ECMPも範囲ごとに評価し、結果が分かれた場合は全体を `PARTIAL` とします。

評価したポリシーやNATの宛先条件も分割の対象です。ポリシーではIPv4・IPv6のCIDR、ホスト、IP範囲、アドレスグループ、否定条件を扱います。NATでは解決できる宛先CIDR、ホスト、オブジェクト、除外条件を扱います。変換前後のプレフィックス長が同じ静的DNATでは、変換後の経路の境界を変換前の範囲に戻して分割します。

後続機器で境界が見つかった場合も、ルール順序とジャンプ先を保って送信元から再評価します。再評価は最大128回、候補経路は最大128件です。上限で打ち切った場合、残りの範囲を `PARTIAL` として表示します。送信元IPやポートの範囲は分割しません。

設定で明示的に停止したインターフェースは、取り込み時に警告を表示し、経路候補から外します。停止した入口・出口を指定すると、Pathと通信条件付きMatrixは `NO_ROUTE` を返します。複数のインターフェースが所属するZoneでは、有効なメンバーのネットワークを使います。

動的ルーティングで実際に使われるRIB、PBRの未対応の照合条件、SD-WAN固有の経路選択、実機のECMPハッシュと分配率は再現しません。

### NAT

**IPアドレスとポートはNAT変換前の値を入力してください。** DNATでは、公開VIPを含むセグメントをDestinationに、公開VIPをDestination IPに指定します。変換後の宛先で経路を検索し直すため、最終的に到達するセグメントが選択した宛先と異なる場合があります。

| Network OS | 経路評価で対応する処理順 |
|---|---|
| Cisco IOS / IOS-XE（内側から外側） | 受信ACL → 経路検索 → 送信元NAT → 送信ACL |
| Cisco IOS / IOS-XE（外側から内側） | 受信ACL → 宛先NAT → 経路検索 → 送信ACL |
| Cisco ASA / FTD | 宛先NAT → 実アドレス・実ポートでACL評価 → 送信元NAT |
| Yamaha RTX | 受信NAT → 経路検索・入出力Filter → 送信NAT |
| VyOS / RouterOS | DNAT → 経路検索 → forward Policy → SNAT |
| Junos SRX | static/destination NAT → 経路検索 → Policy → reverse static/source NAT |
| FortiOS | VIP DNAT → 経路検索 → Policy → Policy SNATまたはcentral SNAT |

単一のIPアドレスやポートへの変換、NAT除外、ルール順序、インターフェース・IP family・プロトコル・ポートの条件を扱います。SRXではプレフィックス長が同じ静的NATとその逆方向のマッピングにも対応します。IOS / IOS-XEでは、送信ACLが拒否した通信でも、その直前に行った送信元NATを表示します。ECMPでは変換結果も経路ごとに保持します。

複数のプール、範囲の割り当て、送信元の部分一致、解決できないオブジェクト、未対応の条件は `PARTIAL` とします。宛先の一部だけが一致する場合は、特定できるアドレス境界で分割し、NATを再評価します。動的PATは変換後の送信元ポートが未確定のため `PARTIAL` です。外側インターフェースのIPが不明なマスカレードも変換結果を確定できません。

#### CiscoのIPv4 NAT

**以前のSnapshotでCisco NATを調べるには、元のconfigを再度取り込んでください。** 古いSnapshotはそのまま残ります。静的NATの公開IPが機器のサブネット外にあるときは、Destinationで「NAT · 公開IP」を選びます。この項目は宛先専用で、直結経路には加えません。

**IOS / IOS-XE** では `ip nat inside` と `ip nat outside` を指定したインターフェース間で `ip nat inside source` を評価します。

- 単一ホストの静的NATとTCP・UDPの静的PATを双方向に評価します。たとえば `ip nat inside source static tcp 10.0.0.10 443 203.0.113.10 8443` では、外側からの宛先 `203.0.113.10:8443` が `10.0.0.10:443` に変わります。内側から逆方向を調べるときはSource portに `443` を指定します。
- `list ACL名 interface IF名 overload` と `list ACL名 pool プール名`（`overload` を含む）では、静的変換を優先し、標準・拡張ACLを順に照合します。`permit` は変換対象、`deny` と暗黙の拒否はそのルールでの変換対象外です。転送の許可・拒否は別途、インターフェースに適用したACLで判定します。
- 外側IPが固定なら変換後のIPを表示します。DHCPのため出口の宛先範囲が不明でも、内側をSource、外側をDestinationに選び、Source IPを指定するとNAT用ACLを照合できます。Destination IPは空欄にします。経路全体は `UNKNOWN` のままです。
- `route-map`、VRFをまたぐ変換、`ip nat outside source`、複数IPのプールや変換先が競合する設定では、確定できない変換を適用しません。

**ASA 8.3以降 / FTD** では、明示的な `(実側nameif,公開側nameif)` のペアを使うCLI設定を評価します。object NATの単一ホストの静的NAT、TCP・UDPの `service` による静的PAT、`dynamic interface`、manual NATの単純な送信元変換に対応します。manual、auto、`after-auto` の順序を考慮します。実際の転送先とNATの指定が一致しない場合や、twice NATなど未対応の条件は `PARTIAL` です。FTDのアプリケーション識別や実行時の検査結果は含みません。

#### FortiOSのNAT

FortiOSでは、IPv4の単一IPのVIP、TCP・UDPの単一ポート転送、VIPグループ、単一IPのoverload・one-to-one IPプールに対応します。インターフェースのサブネット外にある公開VIPは「VIP · 名前」の論理セグメントとして選択できます。VIP名とmapped IPを区別するため、VIP用のポリシーだけでは内部IPへの直接通信を許可しません。

central NATが有効な場合はポリシー側のSNATを無視し、`move` を反映した `central-snat-map` の順序で評価します。central SNATではインターフェース、アドレス、プロトコル、ポートの条件とNAT除外を扱います。ポリシーの `fixedport` やcentral SNATの明示的な単一ポート変換は確定値として扱います。`port-preserve` だけでは動的PATのポートは確定しません。設定を再度取り込むと、新しい解析モデルを別のSnapshotに保存します。

FortiOSで `PARTIAL` になるのは、VIP範囲、負荷分散、重複一致、未参照VIPのローカル処理、複数プール、プール範囲、ポート範囲の変換、VIPの逆方向SNATの優先順位、NGFW policy-basedモードです。非VIPの拒否ルールで `match-vip` が省略されるなど、VIPへの適用を確定できない場合も同様です。FortiOSのIPv6 NATには対応していません。

#### Yamaha RTXのNAT

Yamaha RTXでは、インターフェースに適用された単一の `masquerade` ディスクリプターを扱います。外側アドレスには固定IPv4またはLANの `primary` を指定できます。TCP・UDPの静的IPマスカレード（単一ポートと `外側port=内側port`）、逆方向の固定変換、動的な送信元変換に対応します。

PP・tunnelの選択番号を適用先と経路に保持し、同じ番号のIPv4フィルターとIPv6フィルターを区別します。未適用のディスクリプターは経路評価に使いません。外側アドレスを省略した場合はIPCPとして扱い、LANのIPで代用しません。

RTXのIPCP・MAP-Eなどの動的アドレス、アドレスやポートの範囲・リスト、複数ディスクリプターの連続適用、`nat`・`nat-masquerade`、未対応のオプションは `PARTIAL` です。静的マスカレードに一致しない場合のincoming動作と機器自身宛ての処理も `PARTIAL` です。動的なTCP・UDPマスカレードでは変換後のIPを表示しますが、送信元ポートは確定できません。

旧モデルのSnapshotを更新するには元のconfigを再度取り込んでください。新たに取り込んだ設定に未対応の条件がある場合は、再取り込みを案内せずに解析できない理由を表示します。RTX1200実機での通信は未検証です。

#### NATの制限

NAT設定を読み取れても、経路上での変換を評価できない場合があります。PAN-OSとCisco NX-OSのNAT処理順には未対応です。処理順に対応していない機器でNATを含む経路は `PARTIAL` になります。

単一ルールのtwice NAT、複数のSRX rule-setの優先関係、条件付きの静的NAT逆変換、NAT64、プールごとの分岐、実セッションに基づく戻り通信にも対応していません。

### VyOSの機器自身宛て・機器発通信

Interface・loopbackのIPから、VRFごとに「LOCAL · 機器自身」（local-zoneがあればその名前）を作ります。機器自身宛てはDestination、機器発通信はSourceで選択し、必要に応じてIPを絞ります。通常のSegmentを選んでも、Destination IPがその機器自身のIPならinputとして評価します。

input / output / forward、base/custom chain、jump/default-jump、local-zone、IPv4/IPv6ごとのzone既定動作を分けて評価します。同じrulesetの複数zone pairへの適用も保持します。未定義rulesetや未解決Firewall GroupはPARTIALとし、参照名と設定行を診断情報に残します。

DNAT後の機器自身宛てはinputで評価します。機器発通信はprerouting DNATを通さず、outputの後にSNATを適用します。実サービスの待受、実セッション、機器内ループバック通信は確認しません。IP不明のlocal endpointはUNKNOWNです。

### AlliedWare PlusのVLAN hardware filter

`access-list hardware` → `vlan access-map` / `match access-group` → `vlan filter ... vlan-list ... input` の適用関係を解析します。VLANの範囲・カンマ指定、同じACLの複数VLANへの適用、ルール順序、ICMP typeを保持します。未一致時は通常転送として扱い、管理用standard ACLを中継VLANへ自動適用しません。

未定義access-map/ACL、未対応map条件、port/global/QoSフィルターとの併用は警告とPARTIALで扱います。VLAN ACLが適用されていない方向、同一VLAN内のL2経路、管理プレーンのアクセス制御は対象外です。

### Configを読み込めるNetwork OS

次の表は主な読み取り対象です。すべての構文・OSバージョンや実機動作を網羅していません。通信の判定に使える範囲は、上記の説明と画面のWarning・Unsupportedを併せて確認してください。

| Network OS | 主な読み取り対象 |
|---|---|
| Cisco IOS / IOS-XE | Interface、VLAN、IPv4/IPv6 ACLとbinding、static route、IPv4静的NAT・静的PAT・ACLによる動的NAT |
| Cisco NX-OS | Ethernet/SVI、VLAN、IPv4/IPv6 ACLとbinding、static route |
| Cisco ASA / FTD | Interface/nameif、Zone、Network Object、extended ACL、access-group、static route、object/manual NAT |
| Juniper Junos | set・階層形式、L3論理インターフェース、IRB、VLAN、inet/inet6入出力フィルター、静的経路 |
| Juniper SRX | set・階層形式、Interface、VLAN、Zone、Address Book/Set、Policy、application、static route、NAT |
| Yamaha RTX | Interface、802.1Q VLAN、IPv4/IPv6 Filterとbinding、static route、NAT descriptor |
| Fortinet FortiOS | Interface、VLAN、Zone、Address/Service Object・Group、Policy、static route、Policy NAT |
| Palo Alto PAN-OS | set形式・単一vsys、Interface、Zone、Address/Service Object・Group、Policy、Application、static route、NAT Policy |
| HPE Aruba AOS-CX | Interface、VLAN/SVI、IPv4/IPv6 ACL、apply access-list、static route |
| Arista EOS | Interface、VLAN/SVI、IPv4/IPv6 ACL、ip access-group、static route |
| AlliedWare Plus | Interface、VLAN/IP interface、software/hardware ACL、VLAN hardware filter、static route |
| VyOS | set・1.4.x階層形式、Interface/VIF、Zone/local、Firewall chain・Group・state、static/ECMP/terminal route、NAT |
| ExtremeXOS / VOSS | VLAN/SVIのIPv4・IPv6アドレス、静的経路、動的ACL（ExtremeXOS）、複数行のACEと有効状態（VOSS） |
| MikroTik RouterOS | VLAN/Interface、IPv4/IPv6 Address List・Firewall Filter・static/ECMP route、IPv4 source/destination NAT |

VOSSでは `filter acl ace <ACL番号> <ACE番号> enable` で有効にしたACEだけを判定します。`enable` がない場合は警告を表示し、明示的に停止したACLやACEも判定から外します。IPv6は `ipv6 interface address`、`pktType ipv6`、`filter acl ace ipv6` などを読み取ります。IPv4のルールをIPv6通信には適用しません。

**FortiOSの複数VDOM、PAN-OSの複数vsysを含むファイル**は、同じ名前のルールやオブジェクトを混ぜないため取り込みを停止します。対象のVDOMまたはvsysごとに、必要なインターフェースや参照先の設定を含めてファイルを分けてください。

## 保存・セキュリティ

configの解析と保存はローカルで行います。外部の解析サービスには送信しません。画面のWebフォントはGoogle Fontsを参照します。

Snapshotを保存するときとCanonical JSONを書き出すときに、Password、Secret、SNMP Communityの既知のパターンをマスクします。独自の書式で記述された認証情報は残ることがあるため、共有前に内容を確認してください。

**認証とロールベースのアクセス制御（RBAC）は未実装です。** リモートで利用する場合は認証付きのリバースプロキシを設置し、SQLiteのボリュームへのアクセスも制限してください。脆弱性の報告方法は [SECURITY.md](SECURITY.md) を参照してください。

| 取り込み時の制限 | 上限 |
|---|---|
| アップロードするファイル1件 | 20 MiB |
| 1回に取り込める設定ファイル | 500件 |
| ZIP 1件の展開後の合計サイズ | 50 MiB |
| Composeのnginxを経由するリクエスト全体（multipart） | 64 MiB |

## ローカル開発

CIとコンテナではPython 3.12とNode.js 22を使います。以下の手順はそれぞれリポジトリのルートから開始します。

まずバックエンドを起動します。

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
cd backend
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

別のターミナルでフロントエンドを起動します。

```bash
cd frontend
npm ci
npm run dev -- --host 127.0.0.1
```

[画面](http://localhost:5173) と [API仕様](http://localhost:8000/docs) をブラウザで開けます。Viteは `/api` へのリクエストをポート8000に転送します。

保存先は環境変数 `DATABASE_PATH` で変更できます。省略すると起動ディレクトリからの相対パス `./data/netpolicy.db`（上の手順では `backend/data/netpolicy.db`）に保存します。バックエンドのテストは起動時から専用の一時データベースを使います。

### 実configがない場合の検証ラボ

[検証ラボ](lab/README.md) には5ベンダー・8構成の合成configと変更前後の期待値があります。取り込み用のZIPを作る手順、APIとブラウザでの自動テスト、確認範囲と未対応事項も掲載しています。

Ciscoの例では、[変更前](lab/scenarios/cisco/before/cisco.conf) と [変更後](lab/scenarios/cisco/after/cisco.conf) の設定を**別々に取り込み、2件のSnapshotを作ります**。MatrixまたはPathで、OFFICE（VLAN 10）からSERVER（VLAN 90）への通信を調べます。[期待値](lab/scenarios/cisco/expected.json) と比較してください。

| 通信条件 | 変更前 | 変更後 |
|---|---|---|
| IPv4・TCP 443 | 許可 | 拒否 |
| IPv4・TCP 22 | 拒否 | 拒否 |
| IPv6・TCP 443 | 許可 | 許可 |

[Snapshot Diff](#通信条件付きsnapshot-diff) でIPv4・TCP 443を指定すると、OFFICEの受信ACLの変更が通信にどう影響したかを確認できます。

RouterOS CHRではTCP通信とDNATを実際に検証しました。4台構成ではIPv4・IPv6のECMP通信256接続と、設定のexportを再度取り込んだ解析結果を照合し、両経路で許可する場合と片経路で拒否する場合を確認しました。採取済みのexportは通常のCIでも回帰テストに使います。

### テスト

Backendは仮想環境を有効にしたターミナルで、リポジトリのルートから実行します。

```bash
cd backend
python -m pytest -q
```

Frontendもリポジトリのルートから実行します。Playwrightのブラウザを初回にインストールします。

```bash
cd frontend
npm ci
npx playwright install chromium
npm run build
npm run test:e2e
```

LinuxでブラウザのOS依存ライブラリも必要な場合は、CIと同じ `npx playwright install --with-deps chromium` を使用します。実APIとの統合テストは、Backendの依存関係が入ったPythonを使用します。Frontendディレクトリで実行してください。

```bash
NETPOLICY_TEST_PYTHON=../.venv/bin/python npm run test:integration
```

`NETPOLICY_TEST_PYTHON` の相対パスは `backend` を基準に解決します。仮想環境を有効にしていれば `npm run test:integration` だけで実行できます。

統合テストはポート18000と15173、一時SQLiteデータベースを使い、専用のサーバーを起動します。実際のAPIで取り込み、再読み込み、Matrix、Path、再取り込み、Diff、JSON出力を確認します。Snapshotの切り替え、名前変更、削除、バックアップ、復元も対象です。

[GitHub Actions](.github/workflows/ci.yml) では上記のテストとビルドに加えて、Composeで起動し、nginx経由で取り込んだ設定がバックエンドの再起動後も残ることを確認します。`scripts/container_smoke.py` は合成Snapshotを作成するため、検証専用の環境で実行してください。

過去の検証記録は [基盤（2026-10-03）](docs/verification-2026-10-03.md)、[合成configとネイティブRouterOS（2026-10-05）](docs/verification-2026-10-05.md)、[IPv6・ECMPの実通信（2026-10-15）](docs/verification-2026-10-15.md) にまとめています。

## 通信条件付きSnapshot Diff

比較元と比較先のSnapshotを選び、Protocol・Port・IP familyを指定して「条件を適用」を押します。**結果の上に表示されるのが適用済みの条件です。** 入力欄を編集しただけでは結果は変わりません。

いずれかの条件を指定すると、両方のSnapshotをPathと同じ処理で解析し、NAT、ECMP、経路の変更も判定に反映します。対象はセグメント全体の新規通信で、送信元ポートは未指定です。Protocolを空にしてPortかIP familyを指定すると、TCP・UDP・SCTPを評価します。全セグメントの組み合わせを解析するため、大規模な構成では時間がかかる場合があります。

- **通信差分**では、許可・拒否と `PARTIAL`・`UNKNOWN`・`NO_ROUTE` を区別します。全体の判定が `PARTIAL` のままでも、一部の宛先で判定が変われば差分に表示します。
- 「**宛先範囲ごとの変更前後**」では、NAT前の宛先範囲ごとに判定を比較できます。
- **新規許可・新規拒否**は、セグメント全体で判定が確定したサービスを数えます。一部の範囲だけで判定が変わっても件数には含めません。

PolicyとNetworkの設定差分は通信条件の影響を受けません。設定概要に戻すにはProtocolとPortを空にし、IP familyを「自動」にして条件を適用します。APIでTCP 443を比較する場合は `GET /api/diff?before={id}&after={id}&protocol=tcp&port=443` を使います。

## API

`snapshot_id` を受け取る読み取りAPIでは、省略すると最新のSnapshotを使います。IDは `GET /api/snapshots` で取得できます。存在しないIDや削除済みのIDを指定すると404を返します。引数とスキーマは [開発用APIの仕様](http://localhost:8000/docs) で確認できます。

| Method | Endpoint | 用途 |
|---|---|---|
| GET | `/api/health` | ヘルスチェック |
| POST | `/api/sample/load` | サンプルSnapshot作成 |
| POST | `/api/configs/detect` | 単一configのNetwork OS候補 |
| POST | `/api/configs/preview` | 複数configの検出プレビュー |
| POST | `/api/configs/import` | config / ZIPのImportとSnapshot作成 |
| GET | `/api/snapshots` | Snapshot一覧 |
| PATCH | `/api/snapshots/{id}` | 名前変更（JSON `{"name":"変更前"}`、前後空白を除いた1〜128文字） |
| DELETE | `/api/snapshots/{id}` | 対象と保存configを削除（204） |
| GET | `/api/snapshots/{id}/backup` | SnapshotバックアップJSONのダウンロード |
| POST | `/api/snapshots/restore/preview` | multipart `file` の検証・復元内容確認 |
| POST | `/api/snapshots/restore` | multipart `file` と任意の `name` で新しいSnapshotに復元（201） |
| GET | `/api/devices`、`/api/devices/{device_id}` | 機器一覧・詳細 |
| GET | `/api/policies` | 共通Policy一覧 |
| GET | `/api/matrix`、`/api/matrix/{src}/{dst}` | Matrix・セル根拠 |
| GET | `/api/topology` | Device / SegmentのTopology |
| GET | `/api/reachability` | 経路・Policy・NAT・ECMP解析 |
| GET | `/api/diff?before={id}&after={id}` | Snapshot間Diff |
| GET | `/api/parser/debug` | Canonical Model |
| GET | `/api/parser/warnings` | Warning / Unsupported |
| GET | `/api/parser/capabilities` | Parser対応機能 |

Matrixの一覧・詳細とDiffでは、IPv4は `ip_version=4`、IPv6は `ip_version=6` を指定します。省略すると自動で判定します。選択したIP familyはレスポンスにも含まれます。

Matrixの `evaluation` は、通信条件を指定しない場合は `policy_summary`、`/api/matrix?protocol=tcp&port=443` のように条件を指定すると `path` です。IP familyだけを指定するとTCP・UDP・SCTPを評価します。Portは0〜65535で、ICMPなどポートを使わないプロトコルとは併用できません。

Pathでは `src` と `dst` にセグメントIDを指定します。[検証ラボのCiscoの例](lab/scenarios/cisco/expected.json) で最新のSnapshotを調べる場合は、次のリクエストを使います。

```http
GET /api/reachability?src=cisco-lab-vlan-10&dst=cisco-lab-vlan-90&protocol=tcp&port=443&ip_version=4&source_mode=ingress
```

画面で通常の入口を選んだ場合と同じように、別のルーター配下の `source_ip` を指定するには `source_mode=ingress` を使います。省略時は `source_mode=segment` となり、送信元セグメント外のIPは指定できません。必要に応じて `destination_ip`、`source_port`、`state`、`assume_session`、`icmp_type` も指定できます。

| Pathレスポンス | 内容 |
|---|---|
| `result` | 候補経路を集約した判定 |
| `ingress_acl` | `source_mode=ingress` のときの入口ACLの評価。経路全体の判定は `result` で確認 |
| `paths` | 経路ごとの判定、path、steps、flow、理由 |
| `paths_complete` | 探索上限による打ち切りがないか。実ネットワーク全体の把握を意味しない |
| `path` / `steps` / `flow` | 互換用の先頭経路。複数候補全体を表さない |
| `flow.original` / `flow.current` | 元の通信情報／当該経路の最終通信情報。各hopのflow.currentはPolicy評価時点 |
| hopの `packet_in` / `packet_out` | 受信時／処理後の通信情報 |
| `nat_preview` | 経路未確定時に、選択した出口を仮定して照合したIOSのNAT用ACL。変換は未適用 |
| `steps[].nat[].acl` | IOSのNAT用ACL名、一致結果（`MATCH`、`EXCLUDED`、`PARTIAL`）、根拠の設定行 |
| NAT効果の `before` / `after` / `applied` | 変換前後と適用の有無 |

Importはmultipartの `files`（複数可）、任意の `snapshot_name` と共通の `parser_id`、ファイル名をキーにしたJSON文字列の `parser_ids` / `sites` を受け取ります。ファイルごとの `parser_ids` が共通の `parser_id` より優先されます。単一configの検出には `file` を使います。

## 内部構成とParser追加

```text
Config → Parser Registry → Network OS Parser → CanonicalConfig
                                                 ├─ 設定概要Matrix / Snapshot Diff
                                                 └─ Topology / 経路別探索
                                                     DNAT → routing → Policy → SNAT
                                                          ↓
                                                  ReachabilityResult
                                                          ↓
                                                FastAPI → React UI

SnapshotStore → マスク済みconfig・Canonical ModelをSQLiteへ保存
```

図の処理順は一例です。受信ACLやNATを評価する順序は[機器ごとのNATの説明](#nat)を参照してください。

| 場所 | 役割 |
|---|---|
| `backend/app/parsers/` | Network OS検出・構文解析・設定行のTrace |
| `backend/app/models.py` | Device、Segment、Route、Policy、NATなどの共通モデル |
| `backend/app/analyzer.py` / `matrix_query.py` | 設定概要／通信条件付きMatrix |
| `backend/app/reachability.py` / `path_traversal.py` | 入力の解決と、NAT有無に共通の経路探索・集約 |
| `backend/app/path_topology.py` / `path_results.py` | 接続候補の照合・経路とMatrixの判定集約 |
| `backend/app/routing.py` / `policy_engine.py` / `nat_pipeline.py` | 経路候補、Policy、NATの評価 |
| `backend/app/reachability_models.py` | APIに返す経路・通信情報の型 |
| `backend/app/main.py` / `api/` | FastAPIの初期化・機能別ルーター |
| `backend/app/services/` / `dependencies.py` / `storage.py` | 取り込み、Snapshot解決、Matrixの取得・キャッシュ、SQLite保存 |
| `backend/app/analysis_context.py` / `networks.py` | リクエスト内で共有するトポロジーとIPネットワークの変換 |
| `frontend/src/` | React画面・APIクライアント・テーマ |
| `frontend/src/hooks/` / `components/` | 画面状態・通信処理と表示部品 |
| `frontend/src/styles.css` / `styles/` / `theme.css` | 読込順、共通変数・画面別スタイル、テーマ上書き |

[開発時の変更箇所と回帰確認](docs/refactoring.md) にAPI・判定・画面の変更手順と計測条件をまとめています。

Parserを追加する場合は、`BaseConfigParser` を実装し、`parser_id`、`ParserCapabilities`、`detect()`、`parse()` を定義します。`@ParserRegistry.register` を付け、`parsers/__init__.py` でimportし、fixture・契約テスト・Golden Testを追加してください。共通モデルに既存の意味を表現できる場合は、AnalyzerやUIの変更は原則不要です。新たな処理順や条件を扱う場合は評価側の対応も必要です。

## 仕様確認に使った資料

- [VOSSのACLとACEの既定状態](https://documentation.extremenetworks.com/VOSS/SW/87/VOSSUserGuide/GUID-428C52C9-C394-4E15-8AF0-F77C729467C3.shtml)、[VOSS IPv6](https://documentation.extremenetworks.com/VOSS/SW/81x/ConfigIPv6VOSS_8.1.5_CG.pdf#page=49)、[ExtremeXOSのVLANアドレス](https://documentation.extremenetworks.com/exos_commands_30.7/GUID-DA554845-5824-40EC-9F8D-1C7B97A7392B.shtml)
- [PAN-OSのapplication-default](https://docs.paloaltonetworks.com/ngfw/administration/app-id/application-default)、[AlliedWare Plusの経路選択](https://www.alliedtelesis.com/sites/default/files/file/2021-12/Route_Selection_Feature_Overview_Guide.pdf#page=9)
- [VyOS 1.4 Firewall](https://docs.vyos.io/en/1.4/configuration/firewall/)、[Zone](https://docs.vyos.io/en/1.4/configuration/firewall/zone.html)、[Static routing](https://docs.vyos.io/en/1.4/configuration/protocols/static.html)、[NAT44](https://docs.vyos.io/en/1.4/configuration/nat/nat44.html)
- [SRX NAT overview](https://www.juniper.net/documentation/us/en/software/junos/nat/topics/topic-map/security-nat-overview.html)、[RouterOS packet flow](https://help.mikrotik.com/docs/spaces/ROS/pages/328227/Packet%2BFlow%2Bin%2BRouterOS)
- [FortiOS fixed port](https://docs.fortinet.com/document/fortigate/6.2.1/technical-note-fixed-port-on-firewall-policy/12/fd40732)、[Routing concepts](https://docs.fortinet.com/document/fortigate/7.2.10/administration-guide/139692/routing-concepts)
- [Cisco administrative distance](https://www.cisco.com/c/en/us/support/docs/ip/border-gateway-protocol-bgp/15986-admin-distance.html)、[PAN-OS NAT Policy](https://docs.paloaltonetworks.com/ngfw/networking/nat/nat-policy-rules)
- [AlliedWare Plus x540L 5.5.5 ハードウェアパケットフィルター](https://www.allied-telesis.co.jp/support/list/awp/rel/5.5.5-2.1/613-003277_L/docs/overview-30.html)

- [Yamaha NAT descriptor仕様](https://www.rtpro.yamaha.co.jp/RT/docs/nat-descriptor/command.html)、[NATとFilterの適用位置](https://www.rtpro.yamaha.co.jp/RT/FAQ/IP-Filter/apply-filter-to-interface.html)

- [Cisco IOSのNAT処理順](https://www.cisco.com/c/en/us/support/docs/ip/network-address-translation-nat/6209-5.html)、[IOS XEのNAT設定](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr_nat/configuration/xe-3s/nat-xe-3s-book/iadnat-addr-consv.html)
- [ASAのNATとルール順](https://www.cisco.com/c/en/us/td/docs/security/asa/asa918/configuration/firewall/asa-918-firewall-config/nat-basics.html)、[ASAのACLと実アドレス](https://www.cisco.com/c/en/us/td/docs/security/asa/asa918/configuration/firewall/asa-918-firewall-config.pdf#page=52)、[FTDのアクセス制御](https://www.cisco.com/c/en/us/td/docs/security/firepower/70/fdm/fptd-fdm-config-guide-700/fptd-fdm-access.html)

## ライセンス

[Apache License 2.0](LICENSE)
