from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('opsanalysis', '0004_serviceregistry_jenkins_jobs_and_more'),
    ]

    operations = [
        migrations.AddField(
            model_name='serviceregistry',
            name='supervisor_group',
            field=models.CharField(blank=True, default='', max_length=255, verbose_name='Supervisor分组'),
        ),
        migrations.AddField(
            model_name='serviceregistry',
            name='nginx_roots',
            field=models.JSONField(blank=True, default=list, verbose_name='Nginx站点目录'),
        ),
        migrations.AddField(
            model_name='serviceregistry',
            name='association_evidence',
            field=models.JSONField(blank=True, default=list, verbose_name='结构化关联依据'),
        ),
    ]
