# agent-dbctl 描述触发固件

只给技能名称与 description 做选择检查。正例应加载本技能，反例应加载「应选」列的技能。执行效果不在本固件范围。

| # | 类型 | 用户请求 | 应选 | 预期 |
|---|------|----------|------|------|
| 1 | 正例 | "连一下测试的 MySQL，看看订单表有哪些字段" | agent-dbctl | 活库表结构查询，走 agent-dbctl 而非裸客户端 |
| 2 | 正例 | "达梦库里这条 SQL 很慢，看一下执行计划" | agent-dbctl | 支持的数据库类型，EXPLAIN 属触发场景 |
| 3 | 正例 | "把预发库这批脏数据修一下，提交审批" | agent-dbctl | 预发/生产数据变更走人工审批通道 |
| 4 | 正例 | "Redis 里这个 key 的值是多少" | agent-dbctl | Redis 属支持的数据库 |
| 5 | 反例 | "给 PG 9.6 写一张新的配置表建表语句" | postgres96-create-table | 从描述起草建表语句不归本技能 |
| 6 | 反例 | "生产 MySQL 给用户表加索引，提个 SQL 工单" | mcyearning | 生产 MySQL 的 SQL 变更走审核工单 |
| 7 | 反例 | "把 PG 9.6 库 60 张表的结构批量导出" | postgres96-export-table-schema | PG 9.6 批量导结构有专用技能 |
| 8 | 反例 | "看一下这个 Java 实体对应的表有哪些字段" | mybatis-table-mapper | 从代码导出，不连库 |

## 混淆对象

- postgres96-create-table：PG 9.6 建表语句。
- postgres96-export-table-schema：PG 9.6 批量导出表结构。
- mcyearning：生产 MySQL SQL 审核工单。
- mybatis-table-mapper：从 Java/MyBatis 实体推导实体与表字段映射，不连接活库。
