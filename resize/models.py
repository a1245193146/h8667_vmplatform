from django.core.validators import MinValueValidator, MaxValueValidator
from django.db import models
from django.utils import timezone


# 自动审批阈值：申请扩容量 < 200GB 可自动审批，>= 200GB 需人工审批
AUTO_APPROVE_MAX_ADD_GB = 200


class DiskResizeTask(models.Model):

    STATUS_CHOICES = (
        ('pending_approval', '待审批'),
        ('approved', '已批准'),
        ('rejected', '已驳回'),
        ('pending', '待执行'),
        ('running', '执行中'),
        ('success', '成功'),
        ('failed', '失败'),
    )

    applicant = models.CharField(
        max_length=100, verbose_name='申请人'
    )

    vm_ip = models.GenericIPAddressField(
        verbose_name='虚拟机IP'
    )

    # disk_key: vCenter 磁盘唯一标识
    # 格式: "scsi{controllerKey}:{unitNumber}"
    # 例如: "scsi1000:0", "scsi1000:1"
    disk_key = models.CharField(
        max_length=50,
        verbose_name='磁盘标识',
        help_text='vCenter SCSI 磁盘标识',
        default=''
    )

    disk_label = models.CharField(
        max_length=100,
        verbose_name='磁盘标签',
        help_text='vCenter 磁盘显示名称',
        default=''
    )

    drive_letter = models.CharField(
        max_length=1, verbose_name='盘符',
        blank=True, default=''
    )

    current_size = models.IntegerField(
        verbose_name='当前大小(GB)'
    )

    datastore_name = models.CharField(
        max_length=255, blank=True, default='',
        verbose_name='Datastore'
    )

    datastore_free_gb = models.IntegerField(
        null=True, blank=True,
        verbose_name='申请时存储剩余(GB)'
    )

    add_size = models.IntegerField(
        verbose_name='扩容大小(GB)'
    )

    reason = models.TextField(
        verbose_name='申请原因'
    )

    # 审批相关字段
    approval_status = models.CharField(
        max_length=20,
        choices=(
            ('pending', '待审批'),
            ('auto_approved', '自动批准'),
            ('approved', '管理员批准'),
            ('rejected', '已驳回'),
        ),
        default='pending',
        verbose_name='审批状态'
    )

    approved_by = models.CharField(
        max_length=100,
        null=True, blank=True,
        verbose_name='审批人'
    )

    approved_at = models.DateTimeField(
        null=True, blank=True,
        verbose_name='审批时间'
    )

    reject_reason = models.TextField(
        null=True, blank=True,
        verbose_name='驳回原因'
    )

    # 执行状态
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default='pending_approval',
        verbose_name='任务状态'
    )

    result = models.TextField(
        null=True, blank=True,
        verbose_name='执行结果'
    )

    create_time = models.DateTimeField(
        auto_now_add=True,
        verbose_name='创建时间'
    )

    finish_time = models.DateTimeField(
        null=True, blank=True,
        verbose_name='完成时间'
    )

    class Meta:
        verbose_name = '磁盘扩容任务'
        verbose_name_plural = '磁盘扩容任务'
        ordering = ['-id']

    def __str__(self):
        return f'{self.vm_ip} - {self.disk_label or self.drive_letter}'

    @property
    def needs_approval(self):
        """add_size >= 200GB 需人工审批；< 200GB 可自动审批（存储不足时仍转人工）。"""
        return self.add_size >= AUTO_APPROVE_MAX_ADD_GB


class DomainTask(models.Model):

    applicant = models.CharField(
        max_length=100, verbose_name='申请人'
    )

    domain = models.CharField(
        max_length=255, unique=True, verbose_name='域名'
    )

    backend_ip = models.GenericIPAddressField(
        verbose_name='后端IP地址'
    )

    port = models.IntegerField(
        verbose_name='后端端口',
        validators=[MinValueValidator(1), MaxValueValidator(65535)]
    )

    reason = models.TextField(
        verbose_name='申请原因'
    )

    # 审批字段
    approval_status = models.CharField(
        max_length=20,
        choices=(
            ('pending', '待审批'),
            ('approved', '已批准'),
            ('rejected', '已驳回'),
        ),
        default='pending',
        verbose_name='审批状态'
    )

    approved_by = models.CharField(
        max_length=100, null=True, blank=True, verbose_name='审批人'
    )

    approved_at = models.DateTimeField(
        null=True, blank=True, verbose_name='审批时间'
    )

    reject_reason = models.TextField(
        null=True, blank=True, verbose_name='驳回原因'
    )

    # 执行状态
    STATUS_CHOICES = (
        ('pending_approval', '待审批'),
        ('approved', '已批准'),
        ('rejected', '已驳回'),
        ('pending', '待执行'),
        ('running', '执行中'),
        ('success', '成功'),
        ('failed', '失败'),
    )

    status = models.CharField(
        max_length=20, choices=STATUS_CHOICES, default='pending_approval', verbose_name='任务状态'
    )

    result = models.TextField(
        null=True, blank=True, verbose_name='执行结果'
    )

    create_time = models.DateTimeField(
        auto_now_add=True, verbose_name='创建时间'
    )

    finish_time = models.DateTimeField(
        null=True, blank=True, verbose_name='完成时间'
    )

    class Meta:
        verbose_name = '域名配置任务'
        verbose_name_plural = '域名配置任务'
        ordering = ['-id']

    def __str__(self):
        return f'{self.domain} - {self.applicant}'


class ServerAuthTask(models.Model):
    """Windows 服务器授权登录任务。

    将指定域账号授权登录到指定服务器（写入 AD userWorkstations），
    并将该账号加入服务器本地管理员组。无需人工审批，提交后自动执行。
    """

    # 无审批: 提交即自动批准并异步执行
    STATUS_CHOICES = (
        ('pending', '待执行'),
        ('running', '执行中'),
        ('success', '成功'),
        ('failed', '失败'),
    )

    applicant = models.CharField(
        max_length=100, verbose_name='申请人'
    )

    login_account = models.CharField(
        max_length=100,
        verbose_name='授权域账号',
        help_text='需要授权登录的 AD 域账号 (sAMAccountName)'
    )

    hostname_ip = models.CharField(
        max_length=500,
        verbose_name='服务器IP/主机名',
        help_text='目标服务器，多个用英文逗号分隔'
    )

    reason = models.TextField(
        verbose_name='申请原因'
    )

    # 审批字段（无人工审批，自动批准；保留以与其它模块保持一致）
    approval_status = models.CharField(
        max_length=20,
        choices=(
            ('auto_approved', '自动批准'),
        ),
        default='auto_approved',
        verbose_name='审批状态'
    )

    approved_by = models.CharField(
        max_length=100, null=True, blank=True, verbose_name='审批人'
    )

    approved_at = models.DateTimeField(
        null=True, blank=True, verbose_name='审批时间'
    )

    # 执行状态
    status = models.CharField(
        max_length=20, choices=STATUS_CHOICES, default='pending', verbose_name='任务状态'
    )

    result = models.TextField(
        null=True, blank=True, verbose_name='执行结果'
    )

    create_time = models.DateTimeField(
        auto_now_add=True, verbose_name='创建时间'
    )

    finish_time = models.DateTimeField(
        null=True, blank=True, verbose_name='完成时间'
    )

    class Meta:
        verbose_name = '服务器授权登录任务'
        verbose_name_plural = '服务器授权登录任务'
        ordering = ['-id']

    def __str__(self):
        return f'{self.login_account} -> {self.hostname_ip}'


class TrustSiteTask(models.Model):
    """【已下线·占位】原"设置受信任站点"任务表，仅用于保住表结构。

    受信任站点功能已于 2026-12 下线：视图、任务、服务、表单、接口全部删除，本表
    不再被任何代码读写，也不注册进后台。运维决定暂不删表，所以这个类必须继续存在
    且与表结构保持一致——删掉它，makemigrations 会生成删表迁移，下一次 migrate
    就把历史记录清掉了。确认数据可弃后再删类 + 迁移（执行前先按 MANUAL.md 导出存档）。
    """

    STATUS_CHOICES = (
        ('pending', '待执行'),
        ('running', '执行中'),
        ('success', '成功'),
        ('failed', '失败'),
    )

    applicant = models.CharField(
        max_length=100, verbose_name='申请人'
    )

    domain = models.CharField(
        max_length=255,
        verbose_name='受信任域名',
        help_text='要加入受信任站点的域名，例如: myapp.4307.com'
    )

    reason = models.TextField(
        verbose_name='申请原因'
    )

    # 审批字段（无人工审批，自动批准；保留以与其它模块保持一致）
    approval_status = models.CharField(
        max_length=20,
        choices=(
            ('auto_approved', '自动批准'),
        ),
        default='auto_approved',
        verbose_name='审批状态'
    )

    approved_by = models.CharField(
        max_length=100, null=True, blank=True, verbose_name='审批人'
    )

    approved_at = models.DateTimeField(
        null=True, blank=True, verbose_name='审批时间'
    )

    # 执行状态
    status = models.CharField(
        max_length=20, choices=STATUS_CHOICES, default='pending', verbose_name='任务状态'
    )

    result = models.TextField(
        null=True, blank=True, verbose_name='执行结果'
    )

    create_time = models.DateTimeField(
        auto_now_add=True, verbose_name='创建时间'
    )

    finish_time = models.DateTimeField(
        null=True, blank=True, verbose_name='完成时间'
    )

    class Meta:
        verbose_name = '受信任站点任务'
        verbose_name_plural = '受信任站点任务'
        ordering = ['-id']

    def __str__(self):
        return f'{self.domain} - {self.applicant}'


# ==================== 变更管理 ====================

CHANGE_TYPE_CHOICES = (
    ('db_param', '数据库参数调整'), ('server_migration', '服务器迁移'),
    ('firewall_policy', '防火墙策略调整'), ('core_switch', '核心交换配置修改'),
    ('system_upgrade', '业务系统升级'),
    ('app_config', '应用配置修改'), ('service_param', '服务参数调整'),
    ('permission', '权限调整'), ('script', '脚本修改'),
    ('other', '其他'),
)

CHANGE_TYPE_TO_LEVEL = {
    'db_param': 'major', 'server_migration': 'major', 'firewall_policy': 'major',
    'core_switch': 'major', 'system_upgrade': 'major',
    'app_config': 'normal', 'service_param': 'normal',
    'permission': 'normal', 'script': 'normal',
}

LEVEL_CHOICES = (
    ('major', '重大变更'), ('normal', '一般变更'), ('routine', '日常操作'),
)

DEFAULT_ROLLBACK = '恢复快照和配置还原'


class ChangeRecord(models.Model):
    """变更记录。

    信息化人员登记涉及信息系统运行环境、应用配置、数据结构、
    安全策略的调整。级别由系统按变更类型自动判定，审批默认同意。
    """

    serial_no = models.CharField(
        max_length=50, verbose_name='序号'
    )

    change_type = models.CharField(
        max_length=20, choices=CHANGE_TYPE_CHOICES,
        verbose_name='变更类型'
    )

    server_ip = models.CharField(
        max_length=500, verbose_name='操作服务器IP',
        help_text='多台用英文逗号分隔'
    )

    reason = models.TextField(
        verbose_name='变更原因'
    )

    impact_scope = models.TextField(
        verbose_name='可能影响范围'
    )

    rollback_plan = models.TextField(
        blank=True, default='',
        verbose_name='回退方案'
    )

    level = models.CharField(
        max_length=10, choices=LEVEL_CHOICES,
        default='routine', editable=False,
        verbose_name='级别'
    )

    applicant = models.CharField(
        max_length=100, verbose_name='操作人'
    )

    # 审批默认同意
    approval_status = models.CharField(
        max_length=20,
        choices=(
            ('approved', '已同意'),
        ),
        default='approved',
        verbose_name='审批'
    )

    approved_by = models.CharField(
        max_length=100, default='system',
        verbose_name='审批人'
    )

    approved_at = models.DateTimeField(
        null=True, blank=True,
        verbose_name='审批时间'
    )

    implement_time = models.DateTimeField(
        auto_now_add=True, verbose_name='实施时间'
    )

    class Meta:
        verbose_name = '变更记录'
        verbose_name_plural = '变更记录'
        ordering = ['-id']

    def __str__(self):
        return f'{self.serial_no} - {self.get_change_type_display()}'

    def save(self, *args, **kwargs):
        # 级别由系统按变更类型自动判定，未映射的类型为日常操作
        self.level = CHANGE_TYPE_TO_LEVEL.get(self.change_type, 'routine')
        # 回退方案留空自动补默认
        if not self.rollback_plan or not self.rollback_plan.strip():
            self.rollback_plan = DEFAULT_ROLLBACK
        # 审批默认同意，自动补审批时间
        if not self.approved_at:
            self.approved_at = timezone.now()
        super().save(*args, **kwargs)
