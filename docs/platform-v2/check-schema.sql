-- 只接在 ../iam-v1.sql 和 schema.sql 之后，于一次性空库执行。测试数据最终回滚。
BEGIN;
DO $$
DECLARE
  t uuid; other uuid; root uuid; area uuid; branch uuid; store uuid; archived_store uuid;
  a uuid; m uuid; p uuid; p2 uuid;
  tpl uuid; r uuid; r_mgmt uuid; r_mgmt2 uuid; r_b1 uuid; r_b2 uuid; g uuid; g_mgmt uuid; v bigint;
  iam_domain constant uuid := '00000000-0000-0000-0000-000000000001';
BEGIN
  INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES ('v2test','企业甲') RETURNING tenant_id INTO t;
  INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES ('v2other','企业乙') RETURNING tenant_id INTO other;
  INSERT INTO iam_org_state(tenant_id) VALUES (t),(other);
  INSERT INTO iam_org_node(tenant_id,kind,name) VALUES (t,'HQ','总部') RETURNING id INTO root;
  -- HQ 不可停用或归档
  BEGIN UPDATE iam_org_node SET status='DISABLED' WHERE id=root;
    RAISE EXCEPTION 'hq disabled'; EXCEPTION WHEN check_violation THEN NULL; END;
  INSERT INTO iam_org_node(tenant_id,parent_id,kind,name) VALUES (t,root,'REGION','东区') RETURNING id INTO area;
  INSERT INTO iam_org_node(tenant_id,parent_id,kind,name) VALUES (t,area,'AREA','片区') RETURNING id INTO branch;
  INSERT INTO iam_org_node(tenant_id,parent_id,kind,name) VALUES (t,branch,'STORE','一店') RETURNING id INTO store;
  BEGIN INSERT INTO iam_store(tenant_id,store_id,store_code) VALUES (t,store,'A');
    RAISE EXCEPTION 'missing lifecycle stage'; EXCEPTION WHEN not_null_violation THEN NULL; END;
  INSERT INTO iam_store(tenant_id,store_id,store_code,lifecycle_stage) VALUES (t,store,'HZ01','PREPARING');
  -- 门店编码大小写不敏感去重
  INSERT INTO iam_org_node(tenant_id,parent_id,kind,name) VALUES (t,branch,'STORE','二店') RETURNING id INTO archived_store;
  BEGIN INSERT INTO iam_store(tenant_id,store_id,store_code,lifecycle_stage) VALUES (t,archived_store,'hz01','PREPARING');
    RAISE EXCEPTION 'case-insensitive duplicate store_code'; EXCEPTION WHEN unique_violation THEN NULL; END;
  INSERT INTO iam_store(tenant_id,store_id,store_code,lifecycle_stage) VALUES (t,archived_store,'HZ02','REGULAR');
  -- 归档为终态，节点与门店扩展均不可再改
  UPDATE iam_org_node SET status='ARCHIVED' WHERE id=archived_store;
  BEGIN UPDATE iam_org_node SET status='ACTIVE' WHERE id=archived_store;
    RAISE EXCEPTION 'archived node resurrected'; EXCEPTION WHEN check_violation THEN NULL; END;
  BEGIN UPDATE iam_store SET address='新地址' WHERE store_id=archived_store;
    RAISE EXCEPTION 'archived store mutated'; EXCEPTION WHEN check_violation THEN NULL; END;
  -- 经营阶段与开业日期
  BEGIN UPDATE iam_store SET lifecycle_stage='DISABLED' WHERE store_id=store;
    RAISE EXCEPTION 'node status accepted as stage'; EXCEPTION WHEN check_violation THEN NULL; END;
  UPDATE iam_store SET planned_opening_date=DATE '2027-03-01', address='杭州市西湖区' WHERE store_id=store;
  UPDATE iam_store SET lifecycle_stage='RAMP_UP',actual_opening_date=DATE '2027-03-03',address=NULL WHERE store_id=store;
  IF NOT EXISTS (SELECT FROM iam_store WHERE store_id=store AND planned_opening_date=DATE '2027-03-01'
                 AND actual_opening_date=DATE '2027-03-03' AND lifecycle_stage='RAMP_UP' AND address IS NULL)
    THEN RAISE EXCEPTION 'opening dates or address clear failed'; END IF;
  UPDATE iam_store SET lifecycle_stage='REGULAR',planned_opening_date=NULL,actual_opening_date=NULL WHERE store_id=store;
  IF NOT EXISTS (SELECT FROM iam_store WHERE store_id=store AND lifecycle_stage='REGULAR'
                 AND planned_opening_date IS NULL AND actual_opening_date IS NULL)
    THEN RAISE EXCEPTION 'opening dates not cleared'; END IF;
  -- 组织树结构约束
  BEGIN INSERT INTO iam_org_node(tenant_id,parent_id,kind,name) VALUES (other,root,'AREA','错租');
    RAISE EXCEPTION 'cross-tenant parent accepted'; EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  BEGIN UPDATE iam_org_node SET parent_id=branch WHERE id=area;
    RAISE EXCEPTION 'cycle accepted'; EXCEPTION WHEN check_violation THEN NULL; END;
  BEGIN INSERT INTO iam_org_node(tenant_id,parent_id,kind,name) VALUES (t,store,'AREA','非法下挂');
    RAISE EXCEPTION 'store child accepted'; EXCEPTION WHEN check_violation THEN NULL; END;
  BEGIN INSERT INTO iam_store(tenant_id,store_id,store_code,lifecycle_stage) VALUES (t,area,'X','REGULAR');
    RAISE EXCEPTION 'non-store extension accepted'; EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  BEGIN DELETE FROM iam_store WHERE store_id=store;
    RAISE EXCEPTION 'store deleted'; EXCEPTION WHEN check_violation THEN NULL; END;
  BEGIN DELETE FROM iam_org_node WHERE id=store;
    RAISE EXCEPTION 'node deleted'; EXCEPTION WHEN check_violation THEN NULL; END;
  UPDATE iam_org_node SET name='新店名',parent_id=root,directory_version=2 WHERE id=store;

  -- 人员、多产品内置模板与角色隔离
  INSERT INTO iam_account(phone,display_name,account_type) VALUES ('13000000000','联调员工','PERSONAL') RETURNING account_id INTO a;
  INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES(a,t) RETURNING id INTO m;
  INSERT INTO iam_member_node VALUES(t,m,store,'BELONG'),(t,m,area,'MANAGE');
  INSERT INTO iam_product(product_code,product_name) VALUES('STORE_COPILOT','巡店') RETURNING id INTO p;
  INSERT INTO iam_product(product_code,product_name) VALUES('SCHEDULING','排班') RETURNING id INTO p2;
  INSERT INTO iam_permission_domain VALUES(p,p,1),(p2,p2,1);
  INSERT INTO iam_catalog_release(product_id,version,manifest,request_id)
    VALUES (p,1,'{}'::jsonb,gen_random_uuid()),(p2,1,'{}'::jsonb,gen_random_uuid());
  -- 业务产品禁止声明 DELEGATED 权限
  BEGIN INSERT INTO iam_permission VALUES(p,'bad.delegated','非法','巡店',ARRAY['WEB'],'DELEGATED',false,true,'ACTIVE');
    RAISE EXCEPTION 'business product declared DELEGATED'; EXCEPTION WHEN check_violation THEN NULL; END;
  -- 最小约束样本。实际发行模板的完整权限见 03-contract.md。
  INSERT INTO iam_permission VALUES(p,'inspection.received.read','查看接任巡查','巡店',ARRAY['WECHAT_MINI'],'RESOURCE',false,true,'ACTIVE');
  INSERT INTO iam_permission VALUES(iam_domain,'grant.assign','分配授权','授权管理',ARRAY['WEB'],'DELEGATED',false,true,'ACTIVE');
  INSERT INTO iam_role_template(product_id,version,template_code,name,scope_type)
    VALUES(p,1,'DIRECTOR','执行总监','ORG_SUBTREE') RETURNING template_id INTO tpl;
  INSERT INTO iam_template_permission VALUES(tpl,p,'inspection.received.read');
  -- 不同产品的内置模板允许同名，且不与自定义角色冲突
  INSERT INTO iam_access_role(tenant_id,name,kind,builtin_product_id,builtin_template_code)
    VALUES(t,'执行总监','BUILTIN',p,'DIRECTOR') RETURNING id INTO r_b1;
  INSERT INTO iam_access_role(tenant_id,name,kind,builtin_product_id,builtin_template_code)
    VALUES(t,'执行总监','BUILTIN',p2,'DIRECTOR') RETURNING id INTO r_b2;
  INSERT INTO iam_role_domain(tenant_id,role_id,product_id,template_id,scope_type)
    SELECT t,r_b1,product_id,template_id,scope_type FROM iam_role_template WHERE template_id=tpl;
  IF NOT EXISTS (SELECT FROM iam_role_domain WHERE tenant_id=t AND role_id=r_b1
                  AND product_id=p AND scope_type='ORG_SUBTREE')
    THEN RAISE EXCEPTION 'director scope not inherited from template'; END IF;
  INSERT INTO iam_access_role(tenant_id,name,kind) VALUES(t,'执行总监','CUSTOM') RETURNING id INTO r;
  BEGIN INSERT INTO iam_access_role(tenant_id,name,kind) VALUES(t,'执行总监','CUSTOM');
    RAISE EXCEPTION 'duplicate custom role name'; EXCEPTION WHEN unique_violation THEN NULL; END;

  INSERT INTO iam_role_domain VALUES(t,r,p,tpl,'ORG_SUBTREE');
  INSERT INTO iam_role_permission VALUES(t,r,p,'inspection.received.read');
  BEGIN INSERT INTO iam_role_permission VALUES(t,r,p,'missing.operation');
    RAISE EXCEPTION 'unknown permission'; EXCEPTION WHEN foreign_key_violation THEN NULL; END;

  -- 业务授权允许空 USE（ORG_SUBTREE 默认继承 MANAGE），但禁止挂 ASSIGN 节点
  INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES(t,m,r,p) RETURNING id INTO g;
  BEGIN INSERT INTO iam_grant_node VALUES(t,g,p,store,'ASSIGN');
    RAISE EXCEPTION 'business grant accepted ASSIGN node'; EXCEPTION WHEN check_violation THEN NULL; END;
  -- 一店已迁出东区。收窄只取仍在本人东区管辖下的片区。
  INSERT INTO iam_grant_node VALUES(t,g,p,branch,'USE');
  BEGIN INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES(t,m,r,p);
    RAISE EXCEPTION 'duplicate grant'; EXCEPTION WHEN unique_violation THEN NULL; END;
  UPDATE iam_member_grant SET revoked_at=now() WHERE id=g;
  INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES(t,m,r,p);

  -- 仅 IAM 管理域授权可配置 ASSIGN 节点与可分配目标业务角色，禁止再委派管理域角色
  INSERT INTO iam_access_role(tenant_id,name,kind) VALUES(t,'门店管理员','CUSTOM') RETURNING id INTO r_mgmt;
  INSERT INTO iam_access_role(tenant_id,name,kind) VALUES(t,'区域管理员','CUSTOM') RETURNING id INTO r_mgmt2;
  INSERT INTO iam_role_domain VALUES(t,r_mgmt,iam_domain,NULL,'ASSIGNED_STORES'),(t,r_mgmt2,iam_domain,NULL,'ORG_SUBTREE');
  INSERT INTO iam_role_permission VALUES(t,r_mgmt,iam_domain,'grant.assign');
  INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES(t,m,r_mgmt,iam_domain) RETURNING id INTO g_mgmt;
  INSERT INTO iam_grant_node VALUES(t,g_mgmt,iam_domain,store,'USE'),(t,g_mgmt,iam_domain,store,'ASSIGN');
  INSERT INTO iam_delegated_role(tenant_id,source_role_id,target_role_id,product_id) VALUES(t,r_mgmt,r,p);
  BEGIN INSERT INTO iam_delegated_role(tenant_id,source_role_id,target_role_id,product_id) VALUES(t,r_mgmt,r_mgmt2,iam_domain);
    RAISE EXCEPTION 'management-domain delegation accepted'; EXCEPTION WHEN check_violation THEN NULL; END;

  -- 重登门槛检查
  v:=nextval('iam_authn_order');
  INSERT INTO iam_authz_state VALUES(t,m,p,2,nextval('iam_authn_order'));
  IF NOT EXISTS(SELECT FROM iam_authz_state WHERE membership_id=m AND v<reauth_floor)
    THEN RAISE EXCEPTION 'old login order'; END IF;
  RAISE NOTICE 'V2 DDL checks passed';
END $$;
ROLLBACK;
