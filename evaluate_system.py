import pandas as pd
from sklearn.metrics import accuracy_score, classification_report
import warnings
import os
import json

warnings.filterwarnings('ignore')

def evaluate_system(csv_truth_path, json_pred_path):
    print(f"正在读取人工标签 (CSV): {csv_truth_path}")
    print(f"正在读取系统预测 (JSON): {json_pred_path}\n")
    
    # ==========================================
    # 1. 读取并处理 CSV (Ground Truth)
    # ==========================================
    try:
        df_gt = pd.read_csv(csv_truth_path)
    except Exception as e:
        print(f"读取 CSV 失败: {e}")
        return

    # 自动清理表头前后可能存在的空格
    df_gt.columns = df_gt.columns.str.strip()
    
    # 根据明确的列名提取：file_id, risk_level, decision
    # 转换为字符串并转小写，重命名以区分 ground truth
    try:
        df_gt['risk_gt'] = df_gt['risk_level'].astype(str).str.lower()
        df_gt['action_gt'] = df_gt['decision'].astype(str).str.lower()
    except KeyError as e:
        print(f"致命错误：在 CSV 中找不到列 {e}！")
        print(f"当前识别到的列名有: {df_gt.columns.tolist()}")
        return
        
    df_gt = df_gt[['file_id', 'risk_gt', 'action_gt']]


    # ==========================================
    # 2. 读取并处理 JSON (System Predictions)
    # ==========================================
    try:
        with open(json_pred_path, 'r', encoding='utf-8') as f:
            json_data = json.load(f)
    except Exception as e:
        print(f"读取 JSON 失败: {e}")
        return

    resources_list = json_data.get('resources', [])
    if not resources_list:
        print("错误：JSON 中没有找到 'resources' 列表！")
        return

    df_pred = pd.DataFrame(resources_list)

    # 提取需要的列并统一格式
    try:
        df_pred['file_id'] = df_pred['resource_id']
        df_pred['risk_pred'] = df_pred['risk_level'].astype(str).str.lower()
        df_pred['action_pred'] = df_pred['decision'].astype(str).str.lower()
    except KeyError as e:
        print(f"JSON 解析错误：找不到关键字段 {e}")
        return

    df_pred = df_pred[['file_id', 'risk_pred', 'action_pred']]


    # ==========================================
    # 3. 数据合并 (内连接)
    # ==========================================
    df_eval = pd.merge(df_gt, df_pred, on='file_id', how='inner')

    if df_eval.empty:
        print("错误：合并后数据为空。请检查 CSV 的 'file_id' 与 JSON 的 'resource_id' 中的路径字符串是否完全匹配。")
        return

    print(f"成功匹配到 {len(df_eval)} 个文件，生成报告中...\n")


    # ==========================================
    # 4. 输出评估报告
    # ==========================================
    print("==================================================")
    print("             系统审查性能评估报告                 ")
    print("==================================================\n")

    y_risk_gt = df_eval['risk_gt']
    y_risk_pred = df_eval['risk_pred']
    y_action_gt = df_eval['action_gt']
    y_action_pred = df_eval['action_pred']

    # --- 模块 1：风险等级评估 ---
    print(">>> 1. 风险等级 (Risk Level) 评估 <<<")
    risk_labels = ["safe", "low", "medium", "high"]
    print(f"整体准确率 (Accuracy): {accuracy_score(y_risk_gt, y_risk_pred):.2%}\n")
    print("详细分类报告:")
    print(classification_report(y_risk_gt, y_risk_pred, labels=risk_labels, zero_division=0))

    # --- 模块 2：操作建议评估 ---
    print("\n>>> 2. 操作建议 (Decision) 评估 <<<")
    action_labels = ["pass", "review", "block", "none"]
    print(f"整体准确率 (Accuracy): {accuracy_score(y_action_gt, y_action_pred):.2%}\n")
    print("详细分类报告:")
    print(classification_report(y_action_gt, y_action_pred, labels=action_labels, zero_division=0))

    # --- 模块 3：错误案例追踪 ---
    print("\n>>> 3. 预测错误案例诊断 (Misclassifications) <<<")
    errors_df = df_eval[(df_eval['risk_gt'] != df_eval['risk_pred']) | (df_eval['action_gt'] != df_eval['action_pred'])]

    if errors_df.empty:
        print("系统预测与人工标签 100% 匹配。")
    else:
        print(f"发现 {len(errors_df)} 个不匹配项：\n")
        for index, row in errors_df.iterrows():
            short_name = os.path.basename(row['file_id'])
            print(f"文件: {short_name}")
            if row['risk_gt'] != row['risk_pred']:
                print(f"  - 风险等级: 人工 [{row['risk_gt'].upper()}] | 系统 [{row['risk_pred'].upper()}]")
            if row['action_gt'] != row['action_pred']:
                print(f"  - 操作建议: 人工 [{row['action_gt'].capitalize()}] | 系统 [{row['action_pred'].capitalize()}]")
            print("-" * 30)

if __name__ == "__main__":
    # 请确认文件路径正确
    TRUTH_CSV_FILE = "/home/Newdisk2/aofanyu/project/person_check/lab/label.csv"
    PRED_JSON_FILE = "/home/Newdisk2/aofanyu/project/person_check/outputs/server_scan_20260415_152950_9062305d.json"
    
    evaluate_system(TRUTH_CSV_FILE, PRED_JSON_FILE)