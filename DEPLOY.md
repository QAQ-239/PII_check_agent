# 目标服务器部署说明

如果代码和 conda 环境已经拷贝到目标服务器，推荐直接使用项目根目录下的 `deploy.sh` 统一启动和管理服务。

## 1. 进入项目目录

```bash
cd /path/to/person_check
```

如果目标服务器路径仍是原路径：

```bash
cd /home/Newdisk2/aofanyu/project/person_check
```

## 2. 检查环境

默认使用 conda 环境 `check_py310`：

```bash
./deploy.sh check
```

如果目标服务器 conda 安装路径不同，指定 `CONDA_SH`：

```bash
CONDA_SH=/your/anaconda3/etc/profile.d/conda.sh ./deploy.sh check
```

## 3. 启动服务

默认监听 `0.0.0.0:18080`：

```bash
./deploy.sh start
```

修改端口：

```bash
PORT=18080 ./deploy.sh start
```

启动时预热 LLM：

```bash
PII_LLM_PRELOAD=1 ./deploy.sh start
```

## 4. 常用运维命令

```bash
./deploy.sh status    # 查看进程状态
./deploy.sh health    # 请求 /health
./deploy.sh logs      # 查看实时日志
./deploy.sh restart   # 重启
./deploy.sh stop      # 停止
```

## 5. 浏览器访问

```text
http://目标服务器IP:18080/
```

健康检查：

```text
http://目标服务器IP:18080/health
```

## 6. 端口和防火墙

如果浏览器访问不了，确认：

1. 服务状态：`./deploy.sh status`
2. 健康检查：`./deploy.sh health`
3. 服务器防火墙/安全组已放行端口 `18080`
4. 目标服务器上没有其他进程占用端口：`ss -lntp | grep 18080`
