ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple

WORKDIR /opt/ARL

# 运行期系统依赖：nmap（端口扫描）、curl（healthcheck）；
# build-essential：mmh3==3.0.0 等旧包无 cp312 轮子，需源码编译；
# xvfb/x11vnc/novnc/websockify + chrome 运行库：会话池窗口登录网关（M3）。
# apt 切换清华镜像（debian 官方源在本网络环境下极慢）
RUN sed -i 's|deb.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list.d/debian.sources 2>/dev/null; \
    sed -i 's|deb.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list 2>/dev/null; \
    apt-get update && apt-get install -y --no-install-recommends \
    curl nmap ca-certificates build-essential unzip \
    xvfb x11vnc novnc websockify \
    libglib2.0-0 libnss3 libnspr4 libdbus-1-3 libatk1.0-0 libatk-bridge2.0-0 \
    libcups2 libdrm2 libxkbcommon0 libatspi2.0-0 libxcomposite1 libxdamage1 \
    libxfixes3 libxrandr2 libgbm1 libasound2 libpango-1.0-0 libcairo2 \
    libx11-6 libxcb1 libxext6 libexpat1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.lock.txt ./
RUN pip install --no-cache-dir -r requirements.lock.txt

# NPoC（xing 包）与生产 install.sh 同语义：editable 安装
COPY ARL-NPoC /opt/ARL/ARL-NPoC
RUN pip install --no-cache-dir --no-deps -e /opt/ARL/ARL-NPoC

COPY app ./app
COPY arl_tool ./arl_tool
COPY tools ./tools

# 扫描器二进制：来自构建上下文的 bin/（dev_up.sh / 安装脚本从发行包阶段进来）。
# 仓库里只保留占位文件，所以干净克隆也能构建——只是容器内没有扫描器，
# 相关任务阶段会在运行时报缺少工具，不影响 Web/API。
COPY bin /usr/local/bin-staged
RUN set -eux; \
    find /usr/local/bin-staged -maxdepth 1 -type f ! -name '.*' -exec install -m 0755 {} /usr/local/bin/ \; ; \
    rm -rf /usr/local/bin-staged; \
    for f in /opt/ARL/tools/hostcollision-engine /opt/ARL/app/tools/massdns; do \
      if [ -f "$f" ]; then chmod +x "$f"; fi; \
    done

# Chrome for Testing：构建上下文带了 tools/chrome-for-testing 就直接用；
# 否则按 CHROME_URL 自举下载（默认走 npmmirror，Google 官方源在部分网络不可达）。
# 下载失败不中断构建：镜像只是少了浏览器，截图 / Bing browser 模式 / 动态渲染在
# 运行时会明确报错，可在部署时把 Chrome 挂到同一目录补上。
ARG CHROME_VERSION=151.0.7922.34
ARG CHROME_URL=https://registry.npmmirror.com/-/binary/chrome-for-testing/${CHROME_VERSION}/linux64/chrome-linux64.zip
RUN set -eux; \
    chrome_dir="/opt/ARL/tools/chrome-for-testing/${CHROME_VERSION}"; \
    if [ ! -x "${chrome_dir}/chrome-linux64/chrome" ] && [ -n "${CHROME_URL}" ]; then \
      mkdir -p "${chrome_dir}"; \
      if curl -fsSL --retry 3 --connect-timeout 20 -o /tmp/chrome.zip "${CHROME_URL}"; then \
        unzip -q /tmp/chrome.zip -d "${chrome_dir}"; \
        chmod +x "${chrome_dir}/chrome-linux64/chrome"; \
      else \
        echo "WARN: Chrome for Testing 下载失败，镜像不含浏览器"; \
      fi; \
      rm -f /tmp/chrome.zip; \
    fi

# phantomjs（git 内为 .gz——原始二进制 67MB 超 REST 限制），构建期解压
RUN if [ ! -x /opt/ARL/app/tools/phantomjs ] && [ -f /opt/ARL/app/tools/phantomjs.gz ]; then \
      gunzip -k /opt/ARL/app/tools/phantomjs.gz \
      && chmod +x /opt/ARL/app/tools/phantomjs; \
    fi

# 运行期配置由 compose 以卷挂载覆盖（dev-config.yaml）
COPY app/config.yaml.template app/config.yaml

COPY entrypoint.sh /opt/ARL/entrypoint.sh
RUN chmod +x /opt/ARL/entrypoint.sh

EXPOSE 5013
ENTRYPOINT ["/opt/ARL/entrypoint.sh"]
