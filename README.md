# MOBI-WAF

MOBI-WAF là reverse proxy kiêm tường lửa ứng dụng web (WAF) tự vận hành, xây trên [Caddy](https://caddyserver.com/). Đây là bản fork của [Ingressi](https://github.com/ingres-si/ingressi) (trước đây là Caddy Proxy Manager). Toàn bộ cấu hình được quản lý qua dashboard web và REST API.

Bản fork bổ sung:

- **WAF Coraza + OWASP CRS đọc từ thư mục trên host**: chọn đúng phiên bản CRS, sửa file luật ngay trên dashboard, nạp lại và đồng bộ sang mọi node.
- **Argus Sentinel**: mô hình học máy (ONNX) chấm điểm từng request sau CRS, qua action `mlcheck` của Coraza.
- **CrowdSec** (trên dashboard gọi là **Botnet**): chặn IP theo hành vi và theo blocklist cộng đồng, chạy trước WAF. Có thể chạy độc lập trên từng node hoặc tập trung cho cả cụm.
- **Phân tích tập trung**: node trung tâm đọc lưu lượng và sự kiện WAF của mọi node qua ClickHouse Distributed.
- Xem toàn bộ HTTP request của sự kiện WAF, giờ Việt Nam (UTC+7), các tuỳ chọn chạy Docker rootless.

---

## Mục lục

1. [Kiến trúc và thành phần](#kien-truc)
2. [Chọn kiểu triển khai](#chon-kieu)
3. [Chuẩn bị máy chủ (mọi node)](#chuan-bi)
4. [Lấy mã nguồn và bộ luật OWASP CRS (mọi node)](#ma-nguon)
5. [Triển khai Standalone (một node)](#standalone)
6. [Triển khai cụm nhiều node](#cum)
7. [Tham chiếu biến môi trường (`.env`)](#bien)
8. [Vận hành: cập nhật, sao lưu, xử lý sự cố](#van-hanh)
9. [Tài liệu chi tiết](#tai-lieu)
10. [Giấy phép](#giay-phep)

---

<a id="kien-truc"></a>

## 1. Kiến trúc và thành phần

Đường đi của một request tới một proxy host:

```
Client ──► Caddy :80/:443
            ├─ 1. CrowdSec bouncer   (IP đang bị cấm → 403, không tốn công kiểm tra WAF)
            ├─ 2. Rate limit, access list, geo blocking
            ├─ 3. Coraza WAF: OWASP CRS ──► mlcheck ──► Argus Sentinel (qua unix socket)
            └─ 4. Upstream (ứng dụng được bảo vệ)

Log của Caddy (access.log, waf-audit.log)
            ├─► web: phân tích log → ClickHouse (Analytics, Security events)
            └─► crowdsec: đọc access.log → cảnh báo → quyết định cấm IP
```

Các container:

| Service | Vai trò | Có trong file |
|---|---|---|
| `web` | Dashboard, REST API; dựng cấu hình Caddy từ CSDL (SQLite) và đẩy sang Caddy | `docker-compose.yml` |
| `caddy` | Reverse proxy, TLS, WAF Coraza, CrowdSec bouncer, `mlcheck` | `docker-compose.yml` |
| `l4-port-manager` + `docker-socket-proxy` | Tạo lại container caddy khi cổng L4 (TCP/UDP) thay đổi | `docker-compose.yml` |
| `clickhouse` | CSDL phân tích lưu lượng và sự kiện WAF (profile `clickhouse`) | `docker-compose.yml` |
| `geoipupdate` | Cập nhật CSDL GeoLite2 cho chặn theo quốc gia (profile `geoipupdate`) | `docker-compose.yml` |
| `crowdsec` + `crowdsec-db` | CrowdSec: local API và PostgreSQL riêng của nó | `docker-compose.crowdsec.yml` |
| `argus-sidecar` | Mô hình Argus Sentinel; không có mạng, chỉ có unix socket | `docker-compose.argus.yml` |

`docker-compose.yml` đủ chạy toàn bộ stack trên một node. Mỗi file overlay `docker-compose.<tên>.yml` bổ sung một tính năng hoặc một vai trò trong cụm. Overlay chỉ có tác dụng khi được liệt kê trong biến `COMPOSE_FILE` của `.env`.

---

<a id="chon-kieu"></a>

## 2. Chọn kiểu triển khai

| Kiểu | Khi nào dùng | Giá trị `COMPOSE_FILE` |
|---|---|---|
| **Standalone**, chỉ WAF | Một máy chủ | để trống (chỉ `docker-compose.yml`) |
| **Standalone** + CrowdSec + Argus | Một máy chủ, đủ tính năng | `docker-compose.yml:docker-compose.crowdsec.yml:docker-compose.argus.yml` |
| **Cụm – node trung tâm** | Node quản trị: cấu hình gốc, xem analytics và quản lý CrowdSec cho cả cụm | `docker-compose.yml:docker-compose.clickhouse-central.yml:docker-compose.crowdsec.yml:docker-compose.crowdsec-central.yml:docker-compose.argus.yml` |
| **Cụm – node vệ tinh** | Các node còn lại, nhận cấu hình từ node trung tâm | `docker-compose.yml:docker-compose.clickhouse-shard.yml:docker-compose.crowdsec-agent.yml:docker-compose.argus.yml` |

Muốn bỏ Argus thì xoá `:docker-compose.argus.yml` ở cuối. Quy tắc ghép file:

- `docker-compose.yml` luôn đứng đầu.
- `docker-compose.crowdsec-central.yml` phải đứng **sau** `docker-compose.crowdsec.yml`.
- `docker-compose.crowdsec-agent.yml` dùng **thay cho** `docker-compose.crowdsec.yml`, không bao giờ dùng cả hai.
- Mỗi node chỉ dùng một trong hai file `clickhouse-central` / `clickhouse-shard`.
- Khi đã đặt `COMPOSE_FILE`, Docker không tự đọc `docker-compose.override.yml` nữa. Nếu dùng file đó, hãy thêm nó vào danh sách.

Trong cụm, cấu hình (proxy host, chứng chỉ, cài đặt WAF, file luật WAF, whitelist CrowdSec…) được sửa **ở node trung tâm** và tự đồng bộ sang các node vệ tinh qua **Instance sync**. Tài khoản người dùng **không** đồng bộ: mỗi node có admin riêng.

---

<a id="chuan-bi"></a>

## 3. Chuẩn bị máy chủ (mọi node)

### 3.1. Yêu cầu

| Hạng mục | Tối thiểu | Ghi chú |
|---|---|---|
| Hệ điều hành | Ubuntu Server 22.04 / 24.04 | Hướng dẫn này viết cho Ubuntu, Docker rootless |
| CPU | 2 vCPU (4+ khi có Argus) | Argus mặc định dùng tối đa 2 CPU |
| RAM để **chạy** | 2 GB (4 GB+ khi có CrowdSec, Argus) | Stack nghỉ dùng khoảng 600 MB |
| RAM để **build** image | 8 GB (tính cả swap) | Bước `next build` của image web cần khoảng 6 GB. Máy nhỏ hơn thì build ở máy khác rồi chép image sang ([mục 8.2](#build-noi-khac)) |
| Ổ đĩa | 20 GB+ | Image khoảng 5 GB; ClickHouse tăng theo lưu lượng và số ngày lưu |
| Docker | Engine 24+, Compose v2.24+ | `docker compose version` |
| Mạng ra Internet | Cần khi build | Tải Go module, gói npm, hub CrowdSec, image Docker. Đi qua proxy: [mục 3.5](#proxy) |

Các cổng cần mở:

| Cổng | Ai truy cập | Mục đích |
|---|---|---|
| 80, 443 (TCP), 443 (UDP) | Người dùng | Lưu lượng web (HTTP/3 dùng UDP 443) |
| 3000 (TCP) | Mạng quản trị; trong cụm thêm node trung tâm | Dashboard, Instance sync |
| 9000 (TCP) | Chỉ node trung tâm → node vệ tinh | ClickHouse native (phân tích tập trung) |
| 8080 (TCP) | Chỉ node vệ tinh → node trung tâm | CrowdSec local API (CrowdSec tập trung) |

### 3.2. Tạo user chạy stack

Dùng một user thường, ví dụ `dockerwaf`. Mọi lệnh sau chạy bằng user này, **không dùng `sudo docker`**.

```bash
sudo adduser dockerwaf
sudo usermod -aG sudo dockerwaf      # chỉ để cài đặt; có thể gỡ sau
su - dockerwaf
```

### 3.3. Cài Docker rootless

1. Cài Docker Engine từ apt repo của Docker theo [tài liệu chính thức](https://docs.docker.com/engine/install/ubuntu/), kèm các gói rootless:

   ```bash
   sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin \
     docker-compose-plugin docker-ce-rootless-extras uidmap dbus-user-session
   ```

2. Tắt daemon Docker rootful, cài daemon rootless cho user hiện tại:

   ```bash
   sudo systemctl disable --now docker.service docker.socket
   dockerd-rootless-setuptool.sh install
   ```

   Nếu công cụ báo lỗi AppArmor hoặc user namespace (thường gặp trên Ubuntu 24.04), chạy đúng các lệnh nó in ra rồi chạy lại.

3. Bật daemon khi khởi động máy và giữ chạy sau khi đăng xuất:

   ```bash
   systemctl --user enable --now docker
   sudo loginctl enable-linger dockerwaf
   echo 'export DOCKER_HOST=unix:///run/user/'"$(id -u)"'/docker.sock' >> ~/.bashrc
   source ~/.bashrc
   docker info | grep -i rootless        # phải thấy "rootless"
   ```

### 3.4. Cổng 80/443, đồng bộ giờ, tường lửa

```bash
# Cho phép user thường mở cổng từ 80 trở lên (Docker rootless cần)
echo 'net.ipv4.ip_unprivileged_port_start=80' | sudo tee /etc/sysctl.d/99-rootless-ports.conf
sudo sysctl --system

# Đồng bộ giờ: analytics, cảnh báo, chứng chỉ và dữ liệu giữa các node đều phụ thuộc vào giờ
sudo timedatectl set-ntp true
# Múi giờ của host: các container chạy với TZ=Asia/Ho_Chi_Minh và dùng /etc/localtime của host
sudo timedatectl set-timezone Asia/Ho_Chi_Minh
timedatectl                             # "Time zone: Asia/Ho_Chi_Minh", "System clock synchronized: yes"
```

Ubuntu Server mặc định dùng `Etc/UTC`. Nếu để nguyên, `/etc/localtime` của host lệch với `TZ` của container, nên một số chương trình ghi giờ UTC, số khác ghi giờ Việt Nam. Chi tiết: [documentation/configuration.md](documentation/configuration.md).

Nếu mạng nội bộ có máy chủ NTP riêng, đặt `NTP=<máy chủ>` trong `/etc/systemd/timesyncd.conf` rồi chạy `sudo systemctl restart systemd-timesyncd`.

Tường lửa (ufw). Với Docker rootless, các cổng publish là socket của tiến trình `rootlesskit` nên ufw lọc được như mọi dịch vụ khác:

```bash
sudo ufw allow 22/tcp                   # mở SSH TRƯỚC khi bật ufw
sudo ufw allow 80/tcp
sudo ufw allow 443
sudo ufw allow from <mạng quản trị> to any port 3000 proto tcp
sudo ufw enable
```

Phần quy tắc riêng cho cụm nằm ở [mục 6.6](#cum-firewall).

<a id="proxy"></a>

### 3.5. (Tuỳ chọn) Máy chủ ra Internet qua HTTP proxy

Cần cấu hình proxy ở ba chỗ:

- **Shell của user chạy stack** (để `git clone`, `git pull` ở [mục 4](#ma-nguon) và [8.1](#van-hanh)): thêm vào `~/.bashrc` rồi chạy `source ~/.bashrc`:

  ```bash
  export http_proxy=http://<proxy>:<port> https_proxy=http://<proxy>:<port>
  export no_proxy=localhost,127.0.0.1,10.0.0.0/8
  ```

  Thiếu bước này, `git` báo `Could not resolve host: github.com`. Cũng có thể chỉ đặt cho git: `git config --global http.proxy http://<proxy>:<port>`.

- **Daemon** (để kéo image): tạo `~/.config/systemd/user/docker.service.d/http-proxy.conf`:

  ```ini
  [Service]
  Environment="HTTP_PROXY=http://<proxy>:<port>" "HTTPS_PROXY=http://<proxy>:<port>" "NO_PROXY=localhost,127.0.0.1"
  ```

  rồi chạy `systemctl --user daemon-reload && systemctl --user restart docker`.

- **Lúc build và trong container**: `~/.docker/config.json`. `noProxy` phải chứa tên các service của stack, để các container gọi nhau không đi vòng qua proxy:

  ```json
  {
    "proxies": {
      "default": {
        "httpProxy": "http://<proxy>:<port>",
        "httpsProxy": "http://<proxy>:<port>",
        "noProxy": "localhost,127.0.0.1,web,caddy,clickhouse,crowdsec,crowdsec-db,docker-socket-proxy,l4-port-manager,10.0.0.0/8"
      }
    }
  }
  ```

  Thay `10.0.0.0/8` bằng dải mạng nội bộ giữa các node.

---

<a id="ma-nguon"></a>

## 4. Lấy mã nguồn và bộ luật OWASP CRS (mọi node)

Đặt cả ba thư mục trong home của user chạy stack:

```bash
cd ~
git clone https://github.com/mobytefon/MOBI-WAF.git
git clone https://github.com/coreruleset/coreruleset.git
git clone https://github.com/corazawaf/coraza-coreruleset.git

# Checkout đúng tag, không dùng main
git -C coreruleset checkout v4.25.2            # CRS bản LTS
git -C coraza-coreruleset checkout coraza/v3.8.1  # khớp phiên bản Coraza trong image Caddy
```

Kết quả:

```
/home/dockerwaf/
├── MOBI-WAF/              # mã nguồn, các file compose, .env
├── coreruleset/           # mount read-only vào caddy và web: /etc/coraza/coreruleset
└── coraza-coreruleset/    # mount read-only: /etc/coraza/coraza-coreruleset
```

`WAF_RULES_HOST_DIR` mặc định là `$HOME`, nên với bố cục này **không cần đặt biến đó**. Nếu để bộ luật ở chỗ khác, đặt `WAF_RULES_HOST_DIR=<đường dẫn tuyệt đối>` trong `.env`. Không dùng đường dẫn tương đối, không dùng `~`. Plugin CRS tự viết đặt trong `coreruleset/plugins/`. Chi tiết: [documentation/waf-host-rules.md](documentation/waf-host-rules.md).

Trong cụm, **mọi node** cần hai bản clone này, ở cùng một tag.

---

<a id="standalone"></a>

## 5. Triển khai Standalone (một node)

Làm xong [mục 3](#chuan-bi) và [mục 4](#ma-nguon) trước.

### 5.1. Tạo `.env`

```bash
cd ~/MOBI-WAF
cp .env.example .env
chmod 600 .env
```

Sinh các giá trị bí mật:

```bash
echo "SESSION_SECRET=$(openssl rand -base64 32)"
echo "CLICKHOUSE_PASSWORD=$(openssl rand -hex 24)"
```

Mở `.env` (`nano .env`) và đặt **tối thiểu** các biến sau. Bảng đầy đủ ở [mục 7](#bien).

```env
SESSION_SECRET=<chuỗi ≥ 32 ký tự vừa sinh>
ADMIN_USERNAME=admin
ADMIN_PASSWORD=<≥ 12 ký tự, có chữ hoa, chữ thường, số, ký tự đặc biệt>
BASE_URL=http://<IP hoặc tên miền của node>:3000

# Docker rootless
CADDY_LOGS_DIR=/home/dockerwaf/caddy-logs
DOCKER_SOCKET=/run/user/1000/docker.sock      # 1000 = kết quả của `id -u`

# Analytics
COMPOSE_PROFILES=clickhouse
CLICKHOUSE_PASSWORD=<giá trị vừa sinh>
```

Kiểm tra cú pháp và biến bắt buộc:

```bash
docker compose config --quiet && echo OK
```

### 5.2. Build và khởi động

```bash
docker compose build web caddy l4-port-manager     # lần đầu khoảng 15–30 phút
docker compose up -d
docker compose ps                                  # mọi service "healthy" hoặc "running"
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:3000/api/health   # 200
```

> ⚠️ **Không chạy `docker compose pull` không kèm tên service, cũng không dùng `--pull always`.** Image `web`, `caddy` và `l4-port-manager` vẫn mang tên image của upstream (`ghcr.io/ingres-si/…`). Kéo image về sẽ ghi đè bản build của MOBI-WAF bằng bản Ingressi gốc, vốn thiếu các tính năng của fork. Lần đầu triển khai cũng phải chạy `build` **trước** `up`.

Nếu container `web` cứ khởi động lại, xem `docker compose logs web`. Nguyên nhân thường gặp là `SESSION_SECRET` hoặc `ADMIN_PASSWORD` không đạt yêu cầu. Sửa `.env` rồi chạy `docker compose up -d --force-recreate web`.

### 5.3. Cấu hình ban đầu trên dashboard

Mở `http://<node>:3000/login` và đăng nhập bằng `ADMIN_USERNAME` / `ADMIN_PASSWORD`.

1. **Bật access log**: **Analytics settings → Access log**, bật lên, định dạng **JSON**. Analytics và CrowdSec đều cần access log; mặc định nó tắt.
2. **Bật WAF**: **WAF settings** (`/waf`):
   - **Load the Core Rule Set**: bật.
   - **Global mode**: để **Detection only** trong vài ngày đầu (chỉ ghi nhận, không chặn), sau đó chuyển **Blocking**.
   - **Apply to all … hosts**: bật để mọi proxy host đều dùng WAF, hoặc bật WAF riêng trong từng host.
   - **WAF rule files** (`/waf/rules`) phải liệt kê được các file của CRS. Nếu báo thiếu file, xem lại [mục 4](#ma-nguon).
3. **Tạo proxy host**: **Proxy hosts**, tạo host mới (trang *New proxy host*, `/proxy-hosts/new`), nhập tên miền và upstream (ví dụ `http://10.0.0.50:8080`). Chứng chỉ HTTPS được cấp tự động qua ACME nếu tên miền trỏ về node và cổng 80/443 mở ra Internet. Với mạng nội bộ, dùng chứng chỉ import hoặc chỉ dùng HTTP.
4. **Sau load balancer hoặc CDN**: khai báo **Host defaults → Trusted proxies**, để WAF và CrowdSec thấy IP thật của client. Chỉ ghi **đúng địa chỉ của load balancer/CDN**, không ghi cả dải mạng nội bộ: máy nào nằm trong danh sách cũng tự khai được IP client qua `X-Forwarded-For`, nên có thể né lệnh cấm hoặc khiến IP của người khác bị cấm. Không có LB/CDN thì để trống.

### 5.4. Kiểm tra WAF

Từ một máy khác (thay `app.example.com` bằng tên miền của proxy host):

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: app.example.com' "http://<node>/"                            # 200
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: app.example.com' "http://<node>/?id=1%27%20OR%201=1--"       # 403 ở chế độ Blocking
```

Request bị phát hiện sẽ hiện ở **Security events** (`/security`) kèm toàn bộ HTTP request và vị trí luật khớp.

Kiểm tra IP client: trong **Analytics** hoặc Security events, địa chỉ client phải là IP thật của máy gửi request. Nếu thấy toàn địa chỉ nội bộ của Docker hoặc rootlesskit (ví dụ `10.0.2.x`, `172.x`), Docker rootless đang không truyền IP nguồn. Khi đó chuyển port driver của rootlesskit sang `slirp4netns`, theo mục *Networking* trong [tài liệu Docker rootless](https://docs.docker.com/engine/security/rootless/). Thiếu IP thật, WAF, CrowdSec và access list đều không phân biệt được client.

### 5.5. Thêm CrowdSec (tuỳ chọn)

1. Sinh ba khoá và thêm vào `.env`:

   ```bash
   cd ~/MOBI-WAF
   echo "CROWDSEC_BOUNCER_KEY=$(openssl rand -hex 32)" >> .env
   echo "CROWDSEC_MACHINE_PASSWORD=$(openssl rand -hex 32)" >> .env
   echo "CROWDSEC_DB_PASSWORD=$(openssl rand -hex 32)" >> .env
   ```

2. Thêm overlay vào `COMPOSE_FILE` trong `.env`:

   ```env
   COMPOSE_FILE=docker-compose.yml:docker-compose.crowdsec.yml
   ```

3. Build và khởi động. Lần đầu CrowdSec tải hub và đăng ký với central API, mất tới khoảng 2 phút:

   ```bash
   docker compose build crowdsec
   docker compose up -d
   docker compose ps crowdsec                     # healthy
   docker compose exec crowdsec cscli lapi status
   ```

4. Trên dashboard: **Botnet → Settings**, bật **Botnet protection on**, rồi bật **Apply to all hosts** (hoặc bật trong từng host: **Security → Botnet protection**). Access log JSON ở bước 5.3 là bắt buộc.

Chi tiết: [documentation/crowdsec.md](documentation/crowdsec.md).

### 5.6. Thêm Argus Sentinel (tuỳ chọn)

1. Chép mô hình vào một thư mục trong home:

   ```bash
   git clone --depth 1 --branch v0.2.3 https://github.com/mobytefon/argus-sidecar.git /tmp/argus-sidecar
   mkdir -p ~/argus-model
   cp /tmp/argus-sidecar/model/{model.onnx,tokenizer.json,config.json,preprocess.py,inference_cpu.py} ~/argus-model/
   ```

2. Trong `.env`:

   ```env
   ARGUS_MODEL_DIR=/home/dockerwaf/argus-model
   COMPOSE_FILE=docker-compose.yml:docker-compose.crowdsec.yml:docker-compose.argus.yml
   ```

3. Khởi động sidecar. Image `ghcr.io/mobytefon/argus-sidecar:v0.2.3` được kéo về; nếu không kéo được, Compose build từ GitHub:

   ```bash
   docker compose up -d
   docker compose ps argus-sidecar                 # healthy
   docker compose logs argus-sidecar | grep listening
   ```

4. Trên dashboard, **WAF settings → Custom rules** (toàn cục; hoặc trong một host: **Security → Custom SecLang directives**), dán bộ luật **chỉ phát hiện**, mỗi luật một dòng:

   ```
   SecAction "id:1899999100,phase:2,pass,nolog,noauditlog,mlcheck"
   SecRule TX:argus_is_clean "@streq 0" "id:1899999101,phase:2,pass,log,auditlog,ctl:auditEngine=On,severity:WARNING,msg:'Argus ML detected',tag:'argus-sentinel',logdata:'attack_prob=%{tx.argus_risk_score}'"
   SecRule TX:argus_error "@rx .+" "id:1899999102,phase:2,pass,log,severity:WARNING,msg:'Argus ML unavailable',tag:'argus-sentinel/error',logdata:'reason=%{tx.argus_error}'"
   ```

   Theo dõi sự kiện có tag `argus-sentinel` trong Security events. Khi kết quả đã ổn, thay luật `1899999101` bằng bản chặn (`deny,status:403`) theo [documentation/argus-ml.md](documentation/argus-ml.md#rules). Chế độ WAF phải là **Blocking** thì luật chặn mới có tác dụng. Argus mặc định *fail open*: sidecar dừng hoặc quá tải thì request vẫn đi tiếp và chỉ CRS quyết định.

---

<a id="cum"></a>

## 6. Triển khai cụm nhiều node

Ví dụ ba node trên mạng riêng:

| Node | Địa chỉ | Vai trò |
|---|---|---|
| node1 | `10.0.0.11` | **Trung tâm**: Instance sync master, ClickHouse Distributed, CrowdSec local API + DB |
| node2 | `10.0.0.12` | **Vệ tinh**: Instance sync replica, ClickHouse shard, CrowdSec log processor |
| node3 | `10.0.0.13` | **Vệ tinh**: giống node2 |

```
                 ┌──────────────────── node1 (trung tâm) ────────────────────┐
  quản trị ────► │ dashboard :3000   CrowdSec LAPI :8080   ClickHouse (Dist.) │
                 └──────┬───────────────────▲───────────────────┬────────────┘
     Instance sync :3000│     alert, pull    │:8080   truy vấn :9000│
                 ┌──────▼───────────────────┴───────────────────▼────────────┐
                 │ node2 / node3 (vệ tinh): caddy + WAF + Argus, crowdsec      │
                 │ agent, ClickHouse cục bộ (shard)                           │
                 └────────────────────────────────────────────────────────────┘
```

Mỗi node tự xử lý lưu lượng của mình. Node trung tâm:

- đẩy cấu hình xuống các node vệ tinh (Instance sync);
- đọc analytics của mọi node lúc truy vấn (ClickHouse Distributed, không sao chép dữ liệu);
- nhận cảnh báo CrowdSec từ mọi node, ra quyết định cấm. Mọi node kéo quyết định đó về, nên một IP bị cấm do tấn công node2 cũng bị chặn ở node1 và node3.

Mỗi node vẫn chạy độc lập khi node trung tâm tạm dừng: WAF, rate limit và các quyết định CrowdSec đã kéo về vẫn hoạt động.

### 6.1. Yêu cầu chung

- Làm xong [mục 3](#chuan-bi) và [mục 4](#ma-nguon) trên **cả ba** node.
- **Cùng một commit MOBI-WAF** (cùng phiên bản) trên mọi node.
- **Cùng phiên bản ClickHouse**: đặt `CLICKHOUSE_IMAGE` là một tag cụ thể, giống nhau ở mọi node.
- Mạng riêng giữa các node: ClickHouse (9000), CrowdSec LAPI (8080) và Instance sync qua HTTP đều **không mã hoá**.
- Giờ hệ thống đồng bộ (NTP) trên mọi node.

### 6.2. Bảng biến: giống nhau hay khác nhau giữa các node

| Biến | Quy tắc |
|---|---|
| `SESSION_SECRET` | **Khác nhau** trên từng node |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD` | Tuỳ chọn (tài khoản không đồng bộ) |
| `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD`, `CLICKHOUSE_DB` | **Giống nhau** trên mọi node |
| `CLICKHOUSE_RETENTION_DAYS`, `CLICKHOUSE_IMAGE` | Nên giống nhau |
| `CROWDSEC_BOUNCER_KEY` | **Khác nhau** trên từng node. Khoá của node vệ tinh phải có trong `CROWDSEC_EXTRA_BOUNCERS` của node trung tâm |
| `CROWDSEC_AGENT_ID` / `CROWDSEC_AGENT_PASSWORD` | Mỗi node vệ tinh một cặp; cặp đó phải có trong `CROWDSEC_AGENT_MACHINES` của node trung tâm |
| `CROWDSEC_WEB_MACHINE_PASSWORD` | Mỗi node vệ tinh một mật khẩu, để trang Botnet của node đó xem được (chỉ đọc). Phải có trong `CROWDSEC_AGENT_MACHINES` của node trung tâm dưới tên `ingressi-web-<CROWDSEC_AGENT_ID>` |
| Token Instance sync | Mỗi node vệ tinh một token; nhập cùng giá trị ở node trung tâm và ở node vệ tinh đó |

### 6.3. Sinh toàn bộ bí mật (trên một máy, một lần)

```bash
echo "CLICKHOUSE_PASSWORD (chung)  = $(openssl rand -hex 24)"
echo "node1 SESSION_SECRET          = $(openssl rand -base64 32)"
echo "node1 CROWDSEC_BOUNCER_KEY    = $(openssl rand -hex 32)"
echo "node1 CROWDSEC_MACHINE_PASSWORD = $(openssl rand -hex 32)"
echo "node1 CROWDSEC_DB_PASSWORD    = $(openssl rand -hex 32)"
for n in 2 3; do
  echo "node$n SESSION_SECRET          = $(openssl rand -base64 32)"
  echo "node$n CROWDSEC_AGENT_PASSWORD = $(openssl rand -hex 32)"
  echo "node$n CROWDSEC_WEB_MACHINE_PASSWORD = $(openssl rand -hex 32)"
  echo "node$n CROWDSEC_BOUNCER_KEY    = $(openssl rand -hex 32)"
  echo "node$n Instance sync token     = $(openssl rand -hex 32)"
done
```

Lưu kết quả vào nơi an toàn (trình quản lý mật khẩu). Mật khẩu và khoá của CrowdSec chỉ dùng chữ và số, như `openssl rand -hex` sinh ra.

### 6.4. Node 1 (trung tâm)

```bash
cd ~/MOBI-WAF && cp .env.example .env && chmod 600 .env && nano .env
```

```env
SESSION_SECRET=<node1 SESSION_SECRET>
ADMIN_USERNAME=admin
ADMIN_PASSWORD=<mật khẩu mạnh>
BASE_URL=http://10.0.0.11:3000
CADDY_LOGS_DIR=/home/dockerwaf/caddy-logs
DOCKER_SOCKET=/run/user/1000/docker.sock

COMPOSE_FILE=docker-compose.yml:docker-compose.clickhouse-central.yml:docker-compose.crowdsec.yml:docker-compose.crowdsec-central.yml:docker-compose.argus.yml
COMPOSE_PROFILES=clickhouse

# ClickHouse: giống nhau ở mọi node
CLICKHOUSE_PASSWORD=<CLICKHOUSE_PASSWORD chung>
CLICKHOUSE_IMAGE=clickhouse/clickhouse-server:26.10.4-alpine
# Phân tích tập trung: địa chỉ ClickHouse của các node vệ tinh (bao nhiêu node cũng được, cách nhau bằng dấu cách)
CH_SHARD_HOSTS="10.0.0.12 10.0.0.13"

# CrowdSec của node trung tâm
CROWDSEC_BOUNCER_KEY=<node1 CROWDSEC_BOUNCER_KEY>
CROWDSEC_MACHINE_PASSWORD=<node1 CROWDSEC_MACHINE_PASSWORD>
CROWDSEC_DB_PASSWORD=<node1 CROWDSEC_DB_PASSWORD>
# Publish local API chỉ trên địa chỉ riêng này
CROWDSEC_LAPI_BIND=10.0.0.11
# Tài khoản của node vệ tinh (id:mật khẩu), cách nhau bằng dấu cách. Mỗi node vệ tinh hai tài khoản:
#   waf-nodeN               log processor (CROWDSEC_AGENT_PASSWORD của node đó)
#   ingressi-web-waf-nodeN  trang Botnet của node đó, chỉ đọc (CROWDSEC_WEB_MACHINE_PASSWORD của node đó)
CROWDSEC_AGENT_MACHINES="waf-node2:<node2 CROWDSEC_AGENT_PASSWORD> ingressi-web-waf-node2:<node2 CROWDSEC_WEB_MACHINE_PASSWORD> waf-node3:<node3 CROWDSEC_AGENT_PASSWORD> ingressi-web-waf-node3:<node3 CROWDSEC_WEB_MACHINE_PASSWORD>"
# Bouncer của node vệ tinh (tên:khoá)
CROWDSEC_EXTRA_BOUNCERS="caddy-node2:<node2 CROWDSEC_BOUNCER_KEY> caddy-node3:<node3 CROWDSEC_BOUNCER_KEY>"

# Argus
ARGUS_MODEL_DIR=/home/dockerwaf/argus-model
```

Chép mô hình Argus như ở [bước 5.6](#standalone) (bước 1). Không dùng Argus thì bỏ `:docker-compose.argus.yml` khỏi `COMPOSE_FILE` và bỏ dòng `ARGUS_MODEL_DIR`, ở mọi node. Sau đó:

```bash
docker compose config --quiet && echo OK
docker compose build web caddy l4-port-manager crowdsec
docker compose up -d
docker compose ps
```

### 6.5. Node 2 và node 3 (vệ tinh)

Trên node2 (node3 làm tương tự, thay `2` thành `3` và `10.0.0.12` thành `10.0.0.13`):

```env
SESSION_SECRET=<node2 SESSION_SECRET>
ADMIN_USERNAME=admin
ADMIN_PASSWORD=<mật khẩu mạnh>
BASE_URL=http://10.0.0.12:3000
CADDY_LOGS_DIR=/home/dockerwaf/caddy-logs
DOCKER_SOCKET=/run/user/1000/docker.sock

COMPOSE_FILE=docker-compose.yml:docker-compose.clickhouse-shard.yml:docker-compose.crowdsec-agent.yml:docker-compose.argus.yml
COMPOSE_PROFILES=clickhouse

# ClickHouse: giống node trung tâm
CLICKHOUSE_PASSWORD=<CLICKHOUSE_PASSWORD chung>
CLICKHOUSE_IMAGE=clickhouse/clickhouse-server:26.10.4-alpine
# Publish cổng 9000 chỉ trên địa chỉ riêng của node này
CLICKHOUSE_SHARD_BIND=10.0.0.12

# CrowdSec: chỉ là log processor của local API trung tâm
CROWDSEC_CENTRAL_LAPI_URL=http://10.0.0.11:8080
CROWDSEC_AGENT_ID=waf-node2
CROWDSEC_AGENT_PASSWORD=<node2 CROWDSEC_AGENT_PASSWORD>
CROWDSEC_BOUNCER_KEY=<node2 CROWDSEC_BOUNCER_KEY>
# Trang Botnet của node này đọc cảnh báo và quyết định của cả cụm từ node trung tâm (chỉ đọc).
# Thiếu biến này, trang Botnet ở đây không có dữ liệu.
CROWDSEC_WEB_MACHINE_PASSWORD=<node2 CROWDSEC_WEB_MACHINE_PASSWORD>

# Argus
ARGUS_MODEL_DIR=/home/dockerwaf/argus-model
```

Node vệ tinh **không có** `CROWDSEC_MACHINE_PASSWORD` và `CROWDSEC_DB_PASSWORD`.

```bash
docker compose config --quiet && echo OK
docker compose build web caddy l4-port-manager crowdsec
docker compose up -d
docker compose ps
```

Các node khởi động theo thứ tự nào cũng được: log processor của node vệ tinh tự thử lại cho tới khi local API trung tâm trả lời, và node trung tâm tạm bỏ qua shard chưa sẵn sàng.

<a id="cum-firewall"></a>

### 6.6. Tường lửa trong cụm

Ngoài các quy tắc ở [mục 3.4](#chuan-bi):

```bash
# node1 (trung tâm): chỉ node vệ tinh được gọi CrowdSec local API
sudo ufw allow from 10.0.0.12 to any port 8080 proto tcp
sudo ufw allow from 10.0.0.13 to any port 8080 proto tcp

# node2, node3 (vệ tinh): chỉ node trung tâm được đọc ClickHouse và đẩy Instance sync
sudo ufw allow from 10.0.0.11 to any port 9000 proto tcp
sudo ufw allow from 10.0.0.11 to any port 3000 proto tcp
```

### 6.7. Bật Instance sync (đẩy cấu hình từ node trung tâm)

1. **Trên từng node vệ tinh**: đăng nhập dashboard của node đó → **Fleet → Instance sync**:
   - **Instance mode** = **Replica**, lưu.
   - **Master sync token** = token của node này (sinh ở [6.3](#cum)), lưu.
2. **Trên node trung tâm**: **Fleet → Instance sync**:
   - **Instance mode** = **Master**, lưu.
   - **Add a replica** cho từng node vệ tinh:
     - *Instance name*: `node2`
     - *Base URL*: `http://10.0.0.12:3000`
     - *Replica API token*: token của node2.
3. Ở node trung tâm, cột **Last sync** của từng replica phải có thời điểm và không báo lỗi. Từ giờ, mọi thay đổi trên node trung tâm được đẩy ngay sang các node vệ tinh. Ngoài ra có đồng bộ định kỳ.

Những gì được đồng bộ: proxy host, L4 host, chứng chỉ, access list, cài đặt (WAF, access log, Botnet…), file luật WAF sửa trên dashboard, whitelist CrowdSec. **Không** đồng bộ: tài khoản người dùng, bộ luật CRS clone trên host (mỗi node tự có), `.env`.

> Instance sync qua HTTP gửi token dạng rõ (`INSTANCE_SYNC_ALLOW_HTTP=true` là mặc định của stack này). Chỉ dùng trên mạng riêng, hoặc đặt dashboard của node vệ tinh sau HTTPS. Chi tiết: [documentation/instance-sync.md](documentation/instance-sync.md).

### 6.8. Cấu hình trên node trung tâm

Làm các bước của [mục 5.3](#standalone) (access log JSON, WAF, proxy host, trusted proxies), [5.5 bước 4](#standalone) (bật Botnet protection) và [5.6 bước 4](#standalone) (luật Argus) **trên node trung tâm**. Instance sync sẽ đưa chúng sang các node vệ tinh.

### 6.9. Kiểm tra cụm

Trên node trung tâm:

```bash
cd ~/MOBI-WAF
# Analytics: mỗi node đã có lưu lượng là một dòng
docker exec -it ingressi-clickhouse clickhouse-client --user ingressi --password "<CLICKHOUSE_PASSWORD>" \
  --query "SELECT _shard_num, count() FROM analytics_cluster.traffic_events GROUP BY _shard_num ORDER BY _shard_num"

# CrowdSec: thấy waf-node2, waf-node3, ingressi-web-waf-node2, ingressi-web-waf-node3
# và bouncer caddy-node2, caddy-node3
docker compose exec crowdsec cscli machines list
docker compose exec crowdsec cscli bouncers list
```

Trên node vệ tinh:

```bash
docker compose exec crowdsec cscli lapi status     # đăng nhập được local API trung tâm
```

Trên dashboard node trung tâm:

- **Botnet → Settings → Connection** liệt kê mọi log processor và bouncer ở trạng thái *Connected*.
- **Fleet → Instance sync** cho thấy các replica với *Last sync* gần đây.
- Analytics và Security events hiển thị sự kiện của cả ba node.

Trên dashboard node vệ tinh: **Botnet** báo *read from the central node*, và các trang Alerts, Decisions hiện dữ liệu của cả cụm (chỉ đọc). Nếu trang trống, kiểm tra `CROWDSEC_WEB_MACHINE_PASSWORD` của node đó và cặp `ingressi-web-waf-nodeN` ở node trung tâm.

Thử toàn chuỗi, từ một máy thử có IP riêng (không phải máy quản trị):

1. **Quyết định tới mọi node**: trên node trung tâm chạy `docker compose exec crowdsec cscli decisions add --ip <IP máy thử> --duration 5m`. Trong vòng một chu kỳ pull (mặc định 60 giây), từ máy thử, mọi host đã bật Botnet protection trên cả ba node đều trả `403`. Xong thì gỡ: `cscli decisions delete --ip <IP máy thử>`.
2. **Phát hiện ở node vệ tinh**: từ máy thử, gửi khoảng 20 request tới các đường dẫn khác nhau mà ứng dụng trả `404`, hoặc request tấn công (ví dụ `/?id=1%27%20OR%20%271%27=%271`) khi WAF đang ở **Blocking** (WAF trả `403`), tới một host trên node2. Cảnh báo `crowdsecurity/http-probing` hiện ở **Botnet → Alerts** của node trung tâm, và IP đó bị chặn trên cả ba node. Lưu ý: ứng dụng redirect (`301`/`302`/`307`) đường dẫn lạ thì không tính, và ở chế độ **Detection only** WAF không trả `403`.

### 6.10. Thêm hoặc bớt node

- **Node vệ tinh thứ tư** (`10.0.0.14`):
  1. Chuẩn bị node theo [mục 3](#chuan-bi), [mục 4](#ma-nguon) và [6.5](#cum) (`CROWDSEC_AGENT_ID=waf-node4`, `CLICKHOUSE_SHARD_BIND=10.0.0.14`).
  2. Trên node trung tâm, thêm `waf-node4:<mật khẩu>` và `ingressi-web-waf-node4:<CROWDSEC_WEB_MACHINE_PASSWORD của node4>` vào `CROWDSEC_AGENT_MACHINES`, và `caddy-node4:<khoá>` vào `CROWDSEC_EXTRA_BOUNCERS`.
  3. Thêm `10.0.0.14` vào `CH_SHARD_HOSTS` trong `.env` của node trung tâm (`CH_SHARD_HOSTS="10.0.0.12 10.0.0.13 10.0.0.14"`). Không sửa file nào của repo: ClickHouse dựng lại cụm `waf_cluster` từ biến này mỗi lần khởi động.
  4. Trên node trung tâm, chỉ tạo lại hai service dùng các biến trên:

     ```bash
     docker compose up -d --no-deps crowdsec clickhouse
     docker compose ps        # cột CREATED của ingressi-caddy không đổi
     ```

     `caddy` không bị khởi động lại, nên traffic không gián đoạn. Trong lúc `crowdsec` khởi động lại, bouncer của Caddy vẫn chặn theo danh sách quyết định đang giữ trong bộ nhớ; analytics có thể hụt dữ liệu vài chục giây. Không dùng `docker compose up -d` không kèm tên service ở bước này: nếu `caddy` còn thay đổi chưa áp dụng (image mới build, biến `.env` của caddy đã sửa, file compose đổi sau `git pull`), lệnh đó tạo lại cả `caddy`. Muốn xem trước Compose sẽ làm gì: `docker compose --dry-run up -d`.
  5. Thêm replica ở **Fleet → Instance sync**, và mở tường lửa như [6.6](#cum-firewall).
- **Bớt node**: gỡ replica khỏi Instance sync. Xoá các cặp tương ứng khỏi hai biến CrowdSec, rồi chạy `docker compose exec crowdsec cscli machines delete waf-node3 ingressi-web-waf-node3` và `cscli bouncers delete caddy-node3`. Gỡ địa chỉ của node đó khỏi `CH_SHARD_HOSTS`, rồi chạy `docker compose up -d --no-deps crowdsec clickhouse` trên node trung tâm (như bước 4 ở trên, không khởi động lại `caddy`).

Chi tiết: [documentation/clickhouse-cluster.md](documentation/clickhouse-cluster.md), [documentation/crowdsec-central.md](documentation/crowdsec-central.md).

---

<a id="bien"></a>

## 7. Tham chiếu biến môi trường (`.env`)

`.env.example` có đủ các biến kèm chú thích. Docker Compose chỉ đưa vào container `web` những biến được liệt kê trong phần `environment` của service; những biến chỉ có trong [documentation/configuration.md](documentation/configuration.md) cần thêm vào đó (qua `docker-compose.override.yml`). Cột **Bắt buộc**: ✅ luôn bắt buộc; ⚙️ bắt buộc khi dùng tính năng hoặc overlay đó.

### 7.1. Bảo mật và tài khoản

| Biến | Bắt buộc | Mặc định | Ý nghĩa |
|---|---|---|---|
| `SESSION_SECRET` | ✅ | — | Khoá mã hoá phiên và các bí mật lưu trong CSDL (thông tin DNS provider, khoá riêng của chứng chỉ, token sync). Tối thiểu 32 ký tự (`openssl rand -base64 32`). **Sao lưu cùng CSDL**; mất giá trị này là mất các bí mật đã lưu |
| `SESSION_SECRET_PREVIOUS` | | — | Giá trị cũ khi xoay vòng `SESSION_SECRET` (nhiều giá trị thì cách nhau bằng dấu phẩy). Có thể xoá sau một lần khởi động thành công |
| `ADMIN_USERNAME` | ✅ | `admin` | Tên đăng nhập admin, 3–255 ký tự `A-Z a-z 0-9 _ . @ -` |
| `ADMIN_PASSWORD` | ✅ | — | ≥ 12 ký tự, có chữ hoa, chữ thường, số, ký tự đặc biệt. Đổi giá trị rồi chạy `docker compose up -d` để đặt lại mật khẩu admin |
| `AUTH_ALLOW_SELF_REGISTRATION` | | `false` | Cho phép tự đăng ký tài khoản |
| `AUTH_ALLOW_OAUTH_REGISTRATION` | | `false` | Đăng nhập OAuth lần đầu được tự tạo tài khoản |
| `AUTH_ALLOW_OAUTH_ROLE_FROM_CLAIMS` | | `false` | Tin vai trò (role) do IdP gửi trong claims |
| `AUTH_RATE_LIMIT_ENABLED`, `AUTH_RATE_LIMIT_WINDOW`, `AUTH_RATE_LIMIT_MAX` | | `true`, `60`, `5` | Giới hạn tần suất đăng nhập dashboard |
| `LOGIN_MAX_ATTEMPTS`, `LOGIN_WINDOW_MS`, `LOGIN_BLOCK_MS` | | `5`, `300000`, `900000` | Giới hạn đăng nhập của cổng forward-auth, đổi mật khẩu, liên kết OAuth |

### 7.2. Ứng dụng

| Biến | Bắt buộc | Mặc định | Ý nghĩa |
|---|---|---|---|
| `BASE_URL` | ✅ (thực tế) | `http://localhost:3000` | Địa chỉ người dùng mở dashboard, không có `/` ở cuối. Phải khớp redirect URI khi dùng OAuth |
| `PRIMARY_DOMAIN` | | `ingressi.localhost` | Tên miền chính trong cấu hình Caddy |
| `FORWARD_AUTH_ALLOWED_PORTS` | | — | Cổng ngoài khác 80/443 mà trang được bảo vệ chạy trên đó (ví dụ `8443`) |
| `TRUSTED_CLIENT_IP_HEADER` | | — | Header chứa IP thật của client khi đứng sau CDN (ví dụ `cf-connecting-ip`). Chỉ đặt khi mọi đường vào đều ghi đè header này |
| `LOCAL_LLM_DOMAIN`, `LOCAL_LLM_IP` | | `local-llm`, `host-gateway` | Tên và IP của LLM nội bộ, thêm vào `/etc/hosts` của container web (cho AI analyst) |
| `DATABASE_URL` | | `file:/app/data/ingressi.db` | CSDL cấu hình. Mặc định SQLite; dùng PostgreSQL ngoài thì xem [documentation/postgresql.md](documentation/postgresql.md) |

### 7.3. Docker rootless và đường dẫn trên host

| Biến | Bắt buộc | Mặc định | Ý nghĩa |
|---|---|---|---|
| `CADDY_LOGS_DIR` | Khuyến nghị | volume `caddy-logs` | Thư mục **tuyệt đối** trên host chứa log của Caddy (`/home/<user>/caddy-logs`), dùng chung cho web, caddy và crowdsec. Không dùng `~` |
| `DOCKER_SOCKET` | ⚙️ rootless | `/var/run/docker.sock` | Socket Docker cho `docker-socket-proxy`. Với rootless là `/run/user/<uid>/docker.sock` |
| `WAF_RULES_HOST_DIR` | | `$HOME` | Thư mục **tuyệt đối** chứa hai bản clone `coreruleset` và `coraza-coreruleset` |
| `WAF_RULES_DIR` | | `/etc/coraza` | Đường dẫn của các clone đó bên trong container. Đặt rỗng (`WAF_RULES_DIR=`) để quay về CRS nhúng sẵn trong Caddy |
| `PUID`, `PGID` | | `10001` (web), `10000` (caddy) | UID/GID khi build image |
| `CADDY_GID` | | `10000` | GID của caddy, cấp cho web để đọc log |
| `L4_PORT_MANAGER_POLL_INTERVAL` | | `2` | Chu kỳ (giây) l4-port-manager kiểm tra thay đổi cổng L4 |

### 7.4. Compose

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `COMPOSE_FILE` | — (chỉ `docker-compose.yml`) | Danh sách file compose của node, cách nhau bằng `:`. Xem [mục 2](#chon-kieu) |
| `COMPOSE_PROFILES` | `clickhouse` | `clickhouse` (analytics), `geoipupdate` (cập nhật GeoLite2). Nhiều profile thì cách nhau bằng dấu phẩy |

### 7.5. ClickHouse (analytics)

| Biến | Bắt buộc | Mặc định | Ý nghĩa |
|---|---|---|---|
| `CLICKHOUSE_PASSWORD` | ⚙️ profile `clickhouse` | — | Mật khẩu ClickHouse. Để rỗng **và** bỏ `clickhouse` khỏi `COMPOSE_PROFILES` thì tắt analytics. Trong cụm phải giống nhau |
| `CLICKHOUSE_USER` | | `ingressi` | Trong cụm phải giống nhau |
| `CLICKHOUSE_DB` | | `analytics` | Trong cụm phải giống nhau |
| `CLICKHOUSE_URL` | | `http://clickhouse:8123` | Địa chỉ web dùng để gọi ClickHouse |
| `CLICKHOUSE_RETENTION_DAYS` | | `30` | Số ngày lưu dữ liệu (TTL) |
| `CLICKHOUSE_IMAGE` | Khuyến nghị trong cụm | `clickhouse/clickhouse-server:latest-alpine` | Tag image ClickHouse; chỉ được overlay cụm đọc. Đặt tag cố định giống nhau ở mọi node |
| `CH_SHARD_HOSTS` | ⚙️ `clickhouse-central` | — | Địa chỉ riêng của ClickHouse trên **các node khác** (không gồm node trung tâm), cách nhau bằng dấu cách hoặc dấu phẩy, mỗi địa chỉ có thể kèm `:cổng` (mặc định 9000). Cặp cũ `CH_SHARD2_HOST`, `CH_SHARD3_HOST` vẫn được đọc khi biến này để trống |
| `CLICKHOUSE_SHARD_BIND` | ⚙️ `clickhouse-shard` | — | Địa chỉ riêng của node vệ tinh, nơi publish cổng 9000 |

### 7.6. GeoIP

| Biến | Bắt buộc | Ý nghĩa |
|---|---|---|
| `GEOIPUPDATE_ACCOUNT_ID`, `GEOIPUPDATE_LICENSE_KEY` | ⚙️ profile `geoipupdate` | Tài khoản MaxMind GeoLite2 (miễn phí), cần cho chặn theo quốc gia/ASN và whitelist CrowdSec theo quốc gia |

### 7.7. CrowdSec

| Biến | Dùng ở | Ý nghĩa |
|---|---|---|
| `CROWDSEC_BOUNCER_KEY` | Standalone, trung tâm, vệ tinh | Khoá của bouncer trong Caddy, khác nhau ở từng node. Chỉ đăng ký ở lần khởi động đầu; muốn đổi thì xoá bouncer cũ trước ([crowdsec-central.md](documentation/crowdsec-central.md#rotating-credentials)) |
| `CROWDSEC_MACHINE_PASSWORD` | Standalone, trung tâm | Tài khoản machine của dashboard trên local API |
| `CROWDSEC_DB_PASSWORD` | Standalone, trung tâm | Mật khẩu PostgreSQL riêng của CrowdSec |
| `CROWDSEC_ENROLL_KEY` | Standalone, trung tâm (tuỳ chọn) | Đăng ký engine với CrowdSec console. Blocklist cộng đồng vẫn chạy khi không có khoá này |
| `CROWDSEC_LAPI_BIND` | Trung tâm | Địa chỉ riêng để publish local API (cổng 8080) |
| `CROWDSEC_AGENT_MACHINES` | Trung tâm | `"id:mật_khẩu id:mật_khẩu"`: log processor của các node vệ tinh, và tài khoản đọc của dashboard vệ tinh (`ingressi-web-<id>:…`) nếu có |
| `CROWDSEC_EXTRA_BOUNCERS` | Trung tâm | `"tên:khoá tên:khoá"`: bouncer của các node vệ tinh |
| `CROWDSEC_CENTRAL_LAPI_URL` | Vệ tinh | `http://<node trung tâm>:8080` |
| `CROWDSEC_AGENT_ID`, `CROWDSEC_AGENT_PASSWORD` | Vệ tinh | Cặp của node này trong `CROWDSEC_AGENT_MACHINES` |
| `CROWDSEC_WEB_MACHINE_PASSWORD` | Vệ tinh (tuỳ chọn) | Cho dashboard vệ tinh xem (chỉ đọc) cảnh báo và quyết định của cả cụm. Thêm `ingressi-web-<CROWDSEC_AGENT_ID>:<mật khẩu>` vào `CROWDSEC_AGENT_MACHINES` ở node trung tâm |

Mọi mật khẩu và khoá của CrowdSec chỉ gồm chữ và số (`openssl rand -hex 32`).

### 7.8. Argus Sentinel

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `ARGUS_MODEL_DIR` | — (⚙️ bắt buộc với overlay argus) | Thư mục tuyệt đối chứa `model.onnx`, `tokenizer.json`, `config.json`, `preprocess.py`, `inference_cpu.py` |
| `ARGUS_SIDECAR_VERSION` | `v0.2.3` | Tag image sidecar |
| `ARGUS_THRESHOLD` | `fpr0.1%` | Ngưỡng: preset trong `config.json` (`fpr0.1%`, `fpr0.5%`, `fpr1%`, `0.5`) hoặc một số trong `[0,1]` |
| `ARGUS_WORKERS` | `4` | Số luồng suy luận |
| `ARGUS_MAX_CONCURRENT_RPCS` | `16` | Số request sidecar nhận cùng lúc |
| `ARGUS_MAX_INFLIGHT` | bằng `ARGUS_MAX_CONCURRENT_RPCS` (`16`) | Phía Caddy: số request gửi sang sidecar cùng lúc; vượt quá thì chờ 5 ms rồi đi tiếp không có kết quả ML (`overload`). Không đặt lớn hơn `ARGUS_MAX_CONCURRENT_RPCS` |
| `ARGUS_TIMEOUT_MS` | `50` | Phía Caddy: thời gian tối đa (ms) chờ kết quả ML cho một request, tính cả thời gian xếp hàng |
| `ARGUS_CPUS`, `ARGUS_MEM_LIMIT` | `2`, `512m` | Giới hạn tài nguyên của container |
| `ARGUS_RELOAD_INTERVAL_S` | `5` | Chu kỳ (giây) kiểm tra mô hình mới; `0` là tắt |
| `ARGUS_LOG_REQUESTS` | `all` | Log mỗi lần kiểm tra: `all`, `attack`, `off` |
| `ARGUS_LOG_LEVEL` | `INFO` | Mức log |
| `ARGUS_MIN_REMAINING_MS`, `ORT_INTRA_THREADS` | `5`, `1` | Tinh chỉnh sidecar |
| `ARGUS_USER` | `0:0` | User của sidecar, phải trùng user của caddy |

Hai biến `ARGUS_MAX_INFLIGHT` và `ARGUS_TIMEOUT_MS` thuộc service `caddy` và nằm trong `docker-compose.yml` (không nằm trong overlay), vì `l4-port-manager` tạo lại caddy từ file đó. Chỉ cần đặt chúng trong `.env` như các biến khác, rồi chạy `docker compose up -d`.

### 7.9. Instance sync

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `INSTANCE_SYNC_ALLOW_HTTP` | `true` | Cho phép đồng bộ qua HTTP (mạng nội bộ). `false` thì bắt buộc HTTPS |
| `INSTANCE_SYNC_TIMEOUT_MS` | `60000` | Thời gian tối đa của một lần đồng bộ sang một replica |
| `INSTANCE_SYNC_MODE`, `INSTANCE_MASTER_URL`, `INSTANCE_PULL_TOKEN`, `INSTANCE_PULL_INTERVAL` | — | *Pull replica*: replica mà master không gọi tới được thì tự kéo cấu hình. Giá trị hiện ra khi bấm **Add pull replica** trên trang **Fleet** của master |

Chế độ Master/Replica và token đặt trên trang **Fleet → Instance sync** ([mục 6.7](#cum)).

### 7.10. OAuth2/OIDC (tuỳ chọn)

`OAUTH_ENABLED`, `OAUTH_PROVIDER_NAME`, `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, `OAUTH_ISSUER`, `OAUTH_AUTHORIZATION_URL`, `OAUTH_TOKEN_URL`, `OAUTH_USERINFO_URL`, `OAUTH_ALLOW_AUTO_LINKING`: đăng nhập dashboard qua Keycloak, Authentik… Redirect URI là `{BASE_URL}/api/auth/callback/{provider-id}`. Xem [documentation/oauth.md](documentation/oauth.md).

### 7.11. Nâng cao (thường không cần đổi)

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `CADDY_API_URL` | `http://caddy:2019` | Định danh admin API của Caddy |
| `CADDY_ADMIN_LISTEN`, `CADDY_ADMIN_SOCKET` | unix socket `/run/caddy-admin/admin.sock` | Admin API của Caddy qua unix socket dùng chung. Hai biến phải khớp nhau. Không bao giờ publish cổng 2019 |
| `CADDY_TLS_ADDRESS` | host của `CADDY_API_URL`, cổng 443 | Nơi dashboard đọc chứng chỉ Caddy đang dùng (`off` là tắt) |
| `CERTS_DIRECTORY` | — | Thư mục lưu chứng chỉ |

---

<a id="van-hanh"></a>

## 8. Vận hành

### 8.1. Cập nhật phiên bản

Trên mỗi node (trong cụm: cập nhật mọi node trong cùng một đợt bảo trì, vì các node phải cùng phiên bản):

```bash
cd ~/MOBI-WAF
git pull
docker compose build web caddy l4-port-manager     # thêm crowdsec nếu dùng CrowdSec
docker compose up -d
docker compose ps
```

Chạy lâu thì nên chạy nền và ghi log: `nohup sh -c 'docker compose build web caddy l4-port-manager && docker compose up -d' > ~/deploy.log 2>&1 < /dev/null &`.

Cập nhật CRS: `git -C ~/coreruleset fetch --tags && git -C ~/coreruleset checkout <tag mới>` trên mọi node, rồi bấm **Reload WAF rules** ở trang **WAF rule files** của node trung tâm (hoặc node standalone). Nên chạy **Detection only** một thời gian sau khi lên bản CRS mới.

Đọc [documentation/upgrade-notes.md](documentation/upgrade-notes.md) trước khi nâng cấp.

<a id="build-noi-khac"></a>

### 8.2. Build ở máy khác rồi chép image

Dùng khi máy chủ không đủ RAM để build hoặc không ra được Internet. Trên máy build (≥ 8 GB RAM), cùng commit:

```bash
docker compose build web caddy l4-port-manager
docker save ghcr.io/ingres-si/ingressi-web:latest ghcr.io/ingres-si/ingressi-caddy:latest \
  ghcr.io/ingres-si/ingressi-l4-port-manager:latest | gzip -1 | ssh <máy chủ> 'gunzip | docker load'
```

Trên máy chủ, chạy `docker compose up -d --no-build` (image CrowdSec nhẹ, build trực tiếp trên máy chủ bằng `docker compose build crowdsec`). Dùng `docker images | grep ingressi` để so image ID giữa các node.

### 8.3. Sao lưu

Cần sao lưu:

- **`.env`**, nhất là `SESSION_SECRET`: thiếu nó thì không giải mã được các bí mật trong CSDL.
- **Volume `caddy-manager-data`**: CSDL SQLite của dashboard.
- **Volume `caddy-data`**: chứng chỉ ACME và khoá.

```bash
cd ~/MOBI-WAF
docker compose stop web
docker run --rm -v mobi-waf_caddy-manager-data:/data:ro -v "$PWD":/backup alpine \
  tar czf /backup/mobiwaf-data-$(date +%F).tgz -C /data .
docker compose start web
```

Tên volume có tiền tố là tên project Compose (mặc định là tên thư mục viết thường, `mobi-waf`). Xem bằng `docker volume ls`.

### 8.4. Lệnh hữu ích

```bash
docker compose ps                               # trạng thái các service
docker compose logs -f web                      # log dashboard
docker compose logs -f caddy                    # log Caddy, WAF, mlcheck
docker compose logs -f crowdsec argus-sidecar
docker compose config --services                # các service node này sẽ chạy
docker compose exec crowdsec cscli decisions list
docker compose exec crowdsec cscli alerts list
docker exec ingressi-caddy ls /etc/coraza/coreruleset/rules | head   # CRS đã được mount
curl -s localhost:3000/api/health
```

### 8.5. Xử lý sự cố

| Triệu chứng | Nguyên nhân và cách xử lý |
|---|---|
| `web` khởi động lại liên tục | `SESSION_SECRET` < 32 ký tự hoặc `ADMIN_PASSWORD` không đạt yêu cầu. `docker compose logs web` chỉ rõ biến nào sai. Sửa xong chạy `docker compose up -d --force-recreate web` |
| `docker compose up` báo `set CLICKHOUSE_PASSWORD…` | Profile `clickhouse` đang bật nhưng chưa có mật khẩu |
| Apply cấu hình báo `failed to readfile: open /etc/coraza/...` | Thiếu clone CRS, hoặc `WAF_RULES_HOST_DIR` (mặc định `$HOME`) trỏ sai chỗ; Docker khi đó mount một thư mục rỗng. Kiểm tra bằng `docker exec ingressi-caddy ls /etc/coraza/coreruleset/rules /etc/coraza/coraza-coreruleset/coraza/v3/files` |
| Thiếu `@coraza.conf-recommended` | `coraza-coreruleset` đang ở `main` hoặc tag cũ. Checkout tag `coraza/v3.X.Y` |
| Analytics trống | Chưa bật **Access log** (JSON) ở Analytics settings |
| IP client toàn là IP nội bộ | Chưa khai báo Trusted proxies (khi đứng sau LB/CDN), hoặc Docker rootless không truyền IP nguồn ([mục 5.4](#standalone)) |
| `crowdsec` chưa healthy | Lần đầu cần tới khoảng 2 phút để tải hub. Xem `docker compose logs crowdsec`; sau proxy thì kiểm tra [mục 3.5](#proxy) |
| Node vệ tinh: `cscli lapi status` lỗi | Sai `CROWDSEC_AGENT_ID`/`PASSWORD` so với `CROWDSEC_AGENT_MACHINES` ở trung tâm, hoặc tường lửa chặn 8080. Đổi biến ở trung tâm thì phải restart `crowdsec` ở trung tâm |
| `argus-sidecar` báo `Permission denied` trên `/model` | `ARGUS_MODEL_DIR` không phải đường dẫn tuyệt đối, hoặc user chạy Docker không đọc được thư mục |
| Security events có `Argus ML unavailable` | Sidecar không chạy (`rpc_error`) hoặc quá tải (`overload`). Xem [documentation/argus-ml.md](documentation/argus-ml.md#troubleshooting) |
| Instance sync báo `Sync failed` | Sai token, replica chưa ở chế độ Replica, tường lửa chặn 3000, hoặc hai node khác phiên bản |
| Sau khi đổi cổng L4, caddy mất CRS hoặc log | Có đường dẫn tương đối hoặc dùng `~` trong `.env`. `l4-port-manager` tạo lại caddy từ bên trong container của nó, nơi `~` là `/root`. Dùng đường dẫn tuyệt đối |

---

<a id="tai-lieu"></a>

## 9. Tài liệu chi tiết

| Chủ đề | Tài liệu |
|---|---|
| Triển khai production, file compose theo vai trò | [documentation/production-deployment.md](documentation/production-deployment.md) |
| WAF, chế độ, paranoia level, loại trừ luật | [documentation/waf.md](documentation/waf.md) |
| CRS từ host, trang WAF rule files, reload, đồng bộ | [documentation/waf-host-rules.md](documentation/waf-host-rules.md) |
| Xem toàn bộ HTTP request của sự kiện WAF | [documentation/waf-full-http-request.md](documentation/waf-full-http-request.md) |
| Argus Sentinel | [documentation/argus-ml.md](documentation/argus-ml.md) |
| CrowdSec (Botnet) / CrowdSec tập trung | [documentation/crowdsec.md](documentation/crowdsec.md), [documentation/crowdsec-central.md](documentation/crowdsec-central.md) |
| Analytics / phân tích tập trung | [documentation/analytics.md](documentation/analytics.md), [documentation/clickhouse-cluster.md](documentation/clickhouse-cluster.md) |
| Instance sync | [documentation/instance-sync.md](documentation/instance-sync.md) |
| Toàn bộ biến môi trường | [documentation/configuration.md](documentation/configuration.md) |
| Bảo mật khi chạy production | [documentation/security.md](documentation/security.md) |
| Proxy host, L4, chứng chỉ, access list, rate limit, geo blocking | [documentation/](documentation/) |
| Các tính năng trong `ee/` (alerting, backup định kỳ, SSO, fleet…) | [ee/docs/](ee/docs/README.md) |
| REST API | `/api-docs` trên dashboard |

Tài liệu trong `documentation/` viết bằng tiếng Anh.

---

<a id="giay-phep"></a>

## 10. Giấy phép

MOBI-WAF là bản fork của [Ingressi](https://github.com/ingres-si/ingressi) và giữ nguyên giấy phép của nó:

- Mọi thứ trong `ee/` theo [Elastic License 2.0](ee/LICENSE): được dùng, tự host và sửa đổi, nhưng không được cung cấp cho bên khác dưới dạng dịch vụ hosted hay managed.
- Phần còn lại theo [MIT License](LICENSE).

Next.js chỉ tìm trang và API route trong `app/`, nên mỗi trang hoặc route viết trong `ee/` có một file trong `app/` chỉ để re-export nó. Các file định tuyến này theo MIT và không chứa mã theo Elastic License 2.0. Danh sách nằm ở [ee/README.md](ee/README.md#where-ee-code-lives).

Caddy là thương hiệu của chủ sở hữu tương ứng. MOBI-WAF và Ingressi là các dự án độc lập, không liên kết với và không được dự án Caddy bảo trợ.

Ghi nhận: [Caddy](https://caddyserver.com/), [Ingressi](https://github.com/ingres-si/ingressi), [Coraza](https://coraza.io/) và [OWASP Core Rule Set](https://coreruleset.org/), [CrowdSec](https://www.crowdsec.net/), [Nginx Proxy Manager](https://github.com/NginxProxyManager/nginx-proxy-manager), [Next.js](https://nextjs.org/), [shadcn/ui](https://ui.shadcn.com/), [Drizzle ORM](https://orm.drizzle.team/).
