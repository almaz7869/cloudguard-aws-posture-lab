(() => {
  const samples = {
    insecure: {
      "resources": [
        {"Type":"AWS::S3::Bucket","Name":"customer-uploads-prod","Properties":{"PublicAccessBlockConfiguration":{"BlockPublicAcls":false,"IgnorePublicAcls":false,"BlockPublicPolicy":false,"RestrictPublicBuckets":false},"Encryption":{"Enabled":true},"LoggingEnabled":false}},
        {"Type":"AWS::EC2::SecurityGroup","Name":"web-admin-access","Properties":{"IpPermissions":[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]},{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]}},
        {"Type":"AWS::IAM::Policy","Name":"DeploymentPolicy","Properties":{"PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"*"}]}}},
        {"Type":"AWS::CloudTrail::Trail","Name":"organization-audit","Properties":{"IsLogging":false,"IsMultiRegionTrail":false,"IncludeGlobalServiceEvents":false,"LogFileValidationEnabled":false}}
      ]
    },
    iam: {"PolicyName":"DataAdminPolicy","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Sid":"FullAccess","Effect":"Allow","Action":"*","Resource":"*"},{"Sid":"BucketWrite","Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::finance-exports/*"}]}},
    secure: {"resources":[{"Type":"AWS::S3::Bucket","Name":"private-reports","Properties":{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true},"Encryption":{"Enabled":true},"LoggingEnabled":true}},{"Type":"AWS::EC2::SecurityGroup","Name":"web-tier","Properties":{"IpPermissions":[{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]}},{"Type":"AWS::IAM::Policy","Name":"ReadOnlyReports","Properties":{"PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::private-reports/*"}]}}},{"Type":"AWS::CloudTrail::Trail","Name":"org-trail","Properties":{"IsLogging":true,"IsMultiRegionTrail":true,"IncludeGlobalServiceEvents":true,"LogFileValidationEnabled":true}}]}
  };

  const findings = [];
  let currentFilter = 'all';
  let resourceCount = 0;
  const severityWeight = {Critical:18,High:10,Medium:5,Low:2};
  const severityOrder = {Critical:0,High:1,Medium:2,Low:3};
  const textarea = document.querySelector('#config-input');

  function prettyPath(path) { return path || 'root configuration'; }
  function firstName(object, path) { return object.Name || object.BucketName || object.GroupName || object.PolicyName || object.TrailName || object.GroupId || prettyPath(path); }
  function addFinding(severity,id,title,category,resource,evidence,recommendation) {
    if (findings.some((item) => item.id === id && item.resource === resource)) return;
    findings.push({severity,id,title,category,resource,evidence,recommendation});
  }
  function isTrue(value) { return value === true || String(value).toLowerCase() === 'true'; }
  function isFalse(value) { return value === false || String(value).toLowerCase() === 'false'; }

  function auditPolicy(policy, name) {
    const doc = policy.PolicyDocument || policy.policyDocument || policy;
    if (!Array.isArray(doc.Statement)) return;
    doc.Statement.forEach((statement,index) => {
      if (String(statement.Effect || '').toLowerCase() !== 'allow') return;
      const action = statement.Action;
      const resource = statement.Resource;
      const wildcardAction = action === '*' || (Array.isArray(action) && action.includes('*'));
      const wildcardResource = resource === '*' || (Array.isArray(resource) && resource.includes('*'));
      if (wildcardAction && wildcardResource) {
        addFinding('Critical','IAM-001','Full administrator access allowed','IAM',name,`Statement ${statement.Sid || index+1} allows Action "*" on Resource "*". This grants every supported action across every resource.`,`Replace "*" with only the actions and resource ARNs this role needs. Add conditions for account, region, principal, or data scope where applicable.`);
      } else {
        if (wildcardAction) addFinding('High','IAM-002','Wildcard actions allowed','IAM',name,`Statement ${statement.Sid || index+1} allows all actions (Action "*").`,`List only the API actions the workload requires; separate read and write permissions into focused statements.`);
        if (wildcardResource) addFinding('Medium','IAM-003','Policy scope includes every resource','IAM',name,`Statement ${statement.Sid || index+1} uses Resource "*".`,`Scope the statement to the relevant resource ARN. Keep a wildcard only when the action requires it and document the reason.`);
      }
    });
  }

  function auditBucket(object,path,name) {
    const props = object.Properties || object.properties || object;
    const resource = name || firstName(object,path);
    const pab = props.PublicAccessBlockConfiguration || props.publicAccessBlockConfiguration || {};
    const blockedKeys = ['BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets'];
    const open = blockedKeys.filter((key) => isFalse(pab[key]));
    const aclGrants = props.BucketAcl?.Grants || props.AccessControlList?.Grants || [];
    const publicAcl = aclGrants.some((grant) => /AllUsers|AuthenticatedUsers/i.test(grant.Grantee?.URI || grant.Grantee?.Type || '')) || /public-read|public-read-write/i.test(String(props.AccessControl || ''));
    const policyStatements = props.Policy?.Statement || props.BucketPolicy?.Statement || props.PolicyDocument?.Statement || [];
    const publicPolicy = policyStatements.some((statement) => String(statement.Effect || '').toLowerCase() === 'allow' && (statement.Principal === '*' || statement.Principal?.AWS === '*'));
    if (open.length || publicAcl || publicPolicy) {
      const evidence = [];
      if (open.length) evidence.push(`Public access block is disabled for: ${open.join(', ')}.`);
      if (publicAcl) evidence.push('A bucket ACL grants access to a public or authenticated-users group.');
      if (publicPolicy) evidence.push('A bucket policy allows a wildcard Principal.');
      addFinding('Critical','S3-001','Bucket may allow public access','S3',resource,evidence.join(' '),'Enable all four S3 Block Public Access settings. Remove public ACL or policy grants unless public access is a deliberate, reviewed requirement.');
    }
    const encryption = props.Encryption || props.ServerSideEncryptionConfiguration || props.ServerSideEncryptionByDefault;
    const encryptionEnabled = isTrue(encryption?.Enabled) || Boolean(props.ServerSideEncryptionConfiguration?.Rules?.length) || Boolean(props.ServerSideEncryptionByDefault?.SSEAlgorithm) || Boolean(props.BucketEncryption?.ServerSideEncryptionConfiguration?.Rules?.length);
    if (isFalse(encryption?.Enabled) || encryption === false || (!encryption && props.EncryptionConfigured === false)) {
      addFinding('High','S3-002','Default encryption is disabled','S3',resource,'The configuration explicitly marks default bucket encryption as disabled.','Enable default server-side encryption for new objects. Consider a customer-managed KMS key when your key-control requirements call for one.');
    }
    const logging = props.LoggingEnabled ?? props.LoggingConfiguration?.DestinationBucketName ?? props.BucketLoggingStatus?.LoggingEnabled;
    if (isFalse(logging) || logging === undefined && props.LoggingConfigured === false) {
      addFinding('Medium','S3-003','Bucket access logging is off','S3',resource,'No enabled bucket logging destination was found in the supplied configuration.','Enable server access logging to a separate protected log bucket and set an appropriate retention period.');
    }
    return encryptionEnabled;
  }

  function auditSecurityGroup(object,path,name) {
    const props = object.Properties || object.properties || object;
    const resource = name || firstName(object,path);
    const rules = props.IpPermissions || props.SecurityGroupIngress || props.Ingress || props.ipPermissions || [];
    rules.forEach((rule,index) => {
      const ipv4 = (rule.IpRanges || rule.CidrIp ? (rule.IpRanges || [{CidrIp:rule.CidrIp}]) : []).some((range) => range.CidrIp === '0.0.0.0/0');
      const ipv6 = (rule.Ipv6Ranges || rule.CidrIpv6 ? (rule.Ipv6Ranges || [{CidrIpv6:rule.CidrIpv6}]) : []).some((range) => range.CidrIpv6 === '::/0');
      if (!ipv4 && !ipv6) return;
      const protocol = String(rule.IpProtocol ?? rule.Protocol ?? '').toLowerCase();
      const from = Number(rule.FromPort ?? rule.fromPort ?? -1);
      const to = Number(rule.ToPort ?? rule.toPort ?? from);
      const exposed = [];
      if (protocol === '-1' || from <= 22 && to >= 22) exposed.push('SSH (22)');
      if (protocol === '-1' || from <= 3389 && to >= 3389) exposed.push('RDP (3389)');
      const internet = [ipv4 && '0.0.0.0/0',ipv6 && '::/0'].filter(Boolean).join(' and ');
      if (exposed.length) {
        addFinding('Critical','NET-001','Administrative port open to the internet','Network',resource,`Ingress rule ${index+1} exposes ${exposed.join(' and ')} to ${internet}.`,`Restrict management access to a trusted VPN, bastion, or administrator CIDR. Remove the public rule and check for reachable instances.`);
      } else if (protocol === '-1' || from <= 0 && to >= 65535) {
        addFinding('High','NET-002','All inbound ports open to the internet','Network',resource,`Ingress rule ${index+1} exposes all protocols or ports to ${internet}.`,`Limit ingress to the specific protocol and port range required by the service.`);
      }
    });
  }

  function auditTrail(object,path,name) {
    const props = object.Properties || object.properties || object;
    const resource = name || firstName(object,path);
    if (isFalse(props.IsLogging) || isFalse(props.LoggingEnabled)) addFinding('Critical','CT-001','CloudTrail logging is stopped','CloudTrail',resource,'The trail is explicitly configured not to log events.','Enable the trail and confirm that new management events are arriving in the protected log destination.');
    if (isFalse(props.IsMultiRegionTrail)) addFinding('Medium','CT-002','Trail does not cover all regions','CloudTrail',resource,'IsMultiRegionTrail is disabled or set to false.','Enable a multi-region trail so relevant activity in enabled regions is captured.');
    if (isFalse(props.LogFileValidationEnabled)) addFinding('Medium','CT-003','Log file integrity validation is off','CloudTrail',resource,'LogFileValidationEnabled is disabled or set to false.','Enable log file validation to help detect changes to delivered CloudTrail log files.');
  }

  function classifyObject(object) {
    const type = String(object.Type || object.type || '');
    return {
      bucket:/s3.*bucket|bucket.*s3/i.test(type) || Boolean(object.PublicAccessBlockConfiguration || object.publicAccessBlockConfiguration || object.BucketAcl),
      iam:/iam.*(policy|role)|policy/i.test(type) || Boolean(object.PolicyDocument || object.policyDocument || object.Statement),
      group:/security.?group|security.?group.?ingress/i.test(type) || Boolean(object.IpPermissions || object.SecurityGroupIngress || object.Ingress),
      trail:/cloud.?trail|trail/i.test(type) || 'IsLogging' in object || 'IsMultiRegionTrail' in object
    };
  }

  function auditConfig(config) {
    findings.length = 0;
    const visited = new WeakSet();
    resourceCount = 0;
    function walk(value,path='root') {
      if (!value || typeof value !== 'object' || visited.has(value)) return;
      visited.add(value);
      if (Array.isArray(value)) { value.forEach((item,index) => walk(item,`${path}[${index}]`)); return; }
      const kind = classifyObject(value);
      const isResource = Boolean(value.Type || value.type || value.ResourceName || value.Name || value.PolicyName || value.RoleName || value.BucketName || value.GroupName || value.TrailName || value.GroupId || kind.bucket || kind.iam || kind.group || kind.trail);
      const name = firstName(value,path);
      const hasProps = Boolean(value.Properties || value.properties);
      const target = hasProps ? {...value,...(value.Properties || value.properties)} : value;
      const targetKind = hasProps ? classifyObject({...target,Type:value.Type || value.type}) : kind;
      if (isResource && (targetKind.bucket || targetKind.iam || targetKind.group || targetKind.trail)) resourceCount++;
      if (targetKind.bucket) auditBucket(target,path,name);
      if (targetKind.iam) auditPolicy(target,name);
      if (targetKind.group) auditSecurityGroup(target,path,name);
      if (targetKind.trail) auditTrail(target,path,name);
      const embeddedSecurityConfig = targetKind.bucket || targetKind.iam || targetKind.group || targetKind.trail;
      Object.entries(value).forEach(([key,child]) => {
        if (embeddedSecurityConfig && /^(Properties|properties|PolicyDocument|policyDocument|BucketPolicy|Policy|BucketAcl|AccessControlList|IpPermissions|SecurityGroupIngress|Ingress|PublicAccessBlockConfiguration|ServerSideEncryptionConfiguration)$/i.test(key)) return;
        walk(child,`${path}.${key}`);
      });
    }
    walk(config);
    findings.sort((a,b) => severityOrder[a.severity]-severityOrder[b.severity] || a.id.localeCompare(b.id));
    renderResults();
  }

  function renderResults() {
    const counts = {Critical:0,High:0,Medium:0,Low:0};
    findings.forEach((finding) => counts[finding.severity]++);
    const score = resourceCount ? Math.max(0,100-findings.reduce((sum,item) => sum+severityWeight[item.severity],0)) : null;
    document.querySelector('#score-number').textContent = score === null ? '—' : score;
    document.querySelector('#ring-number').textContent = score === null ? '—' : score;
    document.querySelector('#score-ring').style.background = score === null ? '#e7eee8' : `conic-gradient(#69a478 ${score*3.6}deg,#e7eee8 ${score*3.6}deg)`;
    document.querySelector('#score-caption').textContent = score === null ? 'No supported resources recognized' : score >= 80 ? 'Strong signals in this rule set' : score >= 60 ? 'Some controls need review' : 'Prioritize the critical findings';
    document.querySelector('#critical-count').textContent = counts.Critical;
    document.querySelector('#high-count').textContent = counts.High;
    document.querySelector('#resource-count').textContent = resourceCount;
    document.querySelector('#all-filter-count').textContent = findings.length;
    document.querySelector('#finding-total').textContent = findings.length ? `${findings.length} finding${findings.length===1?'':'s'}` : resourceCount ? 'No findings' : 'No supported resources';
    document.querySelector('#export-button').disabled = !resourceCount;
    const list = document.querySelector('#findings-list');
    const filtered = currentFilter === 'all' ? findings : findings.filter((item) => item.severity === currentFilter);
    if (!filtered.length) {
      list.innerHTML = `<div class="empty-state"><span class="empty-icon">${findings.length ? '✓' : resourceCount ? '◈' : '!'}</span><strong>${findings.length ? 'No findings in this filter' : resourceCount ? 'No risks matched these checks' : 'No supported AWS resources found'}</strong><p>${findings.length ? 'Choose another severity filter to review the remaining results.' : resourceCount ? 'This sample looks good against the checks in the CloudGuard rule set.' : 'Use an AWS-style S3, IAM policy, security group, or CloudTrail configuration.'}</p></div>`;
      return;
    }
    list.innerHTML = '';
    filtered.forEach((finding) => {
      const article = document.createElement('article');
      article.className = 'finding-card';
      article.dataset.severity = finding.severity;
      const top = document.createElement('div');
      top.className = 'finding-top';
      const severity = document.createElement('span');
      severity.className = 'severity-badge';
      severity.textContent = finding.severity.toUpperCase();
      const category = document.createElement('span');
      category.className = 'category-badge';
      category.textContent = finding.category;
      const id = document.createElement('span');
      id.className = 'finding-id';
      id.textContent = finding.id;
      top.append(severity,category,id);
      const title = document.createElement('h3');
      title.textContent = finding.title;
      const resource = document.createElement('p');
      resource.className = 'resource-name';
      resource.textContent = finding.resource;
      const evidence = document.createElement('p');
      evidence.className = 'evidence';
      evidence.textContent = finding.evidence;
      const recommendation = document.createElement('div');
      recommendation.className = 'recommendation';
      const fix = document.createElement('b');
      fix.textContent = 'FIX';
      const text = document.createElement('span');
      text.textContent = finding.recommendation;
      recommendation.append(fix,text);
      article.append(top,title,resource,evidence,recommendation);
      list.append(article);
    });
  }

  function showToast(text) {
    const toast = document.querySelector('#toast');
    toast.textContent = text;
    toast.classList.add('show');
    clearTimeout(showToast.timer);
    showToast.timer = setTimeout(() => toast.classList.remove('show'),2200);
  }

  function scan() {
    const status = document.querySelector('#input-status');
    try {
      const config = JSON.parse(textarea.value);
      auditConfig(config);
      status.textContent = `Scan complete · ${resourceCount} resource${resourceCount===1?'':'s'} reviewed`;
      status.style.color = '#598166';
    } catch (error) {
      findings.length = 0;
      resourceCount = 0;
      document.querySelector('#score-number').textContent = '—';
      document.querySelector('#ring-number').textContent = '—';
      document.querySelector('#score-ring').style.background = '#e7eee8';
      document.querySelector('#score-caption').textContent = 'Fix JSON to run the audit';
      document.querySelector('#critical-count').textContent = '—';
      document.querySelector('#high-count').textContent = '—';
      document.querySelector('#resource-count').textContent = '—';
      document.querySelector('#all-filter-count').textContent = '0';
      document.querySelector('#finding-total').textContent = 'Fix JSON to scan';
      document.querySelector('#export-button').disabled = true;
      document.querySelector('#findings-list').innerHTML = '<div class="empty-state"><span class="empty-icon">!</span><strong>Correct the JSON before scanning</strong><p>Results from an earlier scan were cleared.</p></div>';
      status.textContent = `JSON error · ${error.message}`;
      status.style.color = '#bd5454';
      textarea.focus();
    }
  }

  document.querySelector('#audit-button').addEventListener('click',scan);
  document.querySelector('#sample-select').addEventListener('change',(event) => {
    textarea.value = JSON.stringify(samples[event.target.value],null,2);
    document.querySelector('#input-status').textContent = 'Example configuration ready';
  });
  document.querySelectorAll('.filter-chip').forEach((chip) => chip.addEventListener('click',() => {
    currentFilter = chip.dataset.filter;
    document.querySelectorAll('.filter-chip').forEach((item) => item.classList.toggle('active',item===chip));
    if (document.querySelector('#score-number').textContent !== '—') renderResults();
  }));
  document.querySelector('#upload-button').addEventListener('click',() => document.querySelector('#file-input').click());
  document.querySelector('#file-input').addEventListener('change',async(event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      textarea.value = await file.text();
      document.querySelector('#input-status').textContent = `${file.name} · loaded locally`;
    } catch {
      document.querySelector('#input-status').textContent = 'Could not read that file.';
    }
    event.target.value = '';
  });
  document.querySelector('#export-button').addEventListener('click',() => {
    const report = {generatedAt:new Date().toISOString(),tool:'CloudGuard AWS Posture Lab',mode:'local rule-based scan',resourcesReviewed:resourceCount,postureScore:Number(document.querySelector('#score-number').textContent),findings};
    const blob = new Blob([JSON.stringify(report,null,2)],{type:'application/json'});
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'cloudguard-audit-report.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href),1000);
  });
  document.querySelector('#help-button').addEventListener('click',() => document.querySelector('#about-dialog').showModal());
  document.querySelector('#close-dialog').addEventListener('click',() => document.querySelector('#about-dialog').close());
  document.querySelector('#dialog-done').addEventListener('click',() => document.querySelector('#about-dialog').close());
  document.querySelectorAll('.nav-link').forEach((link) => link.addEventListener('click',() => {
    document.querySelectorAll('.nav-link').forEach((item) => item.classList.toggle('selected',item===link));
  }));

  textarea.value = JSON.stringify(samples.insecure,null,2);
  scan();
})();
