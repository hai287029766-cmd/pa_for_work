"""dudu-core M4b 独立插件包：分诊（GitLab / Meego）、外发回帖与纯展示总览卡。

设计底线：
- 本目录为完全独立的插件脚本，由例行任务或 dudu tool 调用；
- dudu_core/ 严禁 import plugins；
- 单个插件异常绝不影响内核主循环。
"""
