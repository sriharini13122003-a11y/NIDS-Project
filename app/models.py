from django.db import models

class NetworkLog(models.Model):
    timestamp = models.DateTimeField(auto_now_add=True)
    source_ip = models.CharField(max_length=100)
    destination_ip = models.CharField(max_length=100)
    protocol = models.CharField(max_length=20)
    length = models.IntegerField(default=0)
    label = models.CharField(max_length=50) # 'normal' or attack type
    
    # Feature Data for Inspection
    src_bytes = models.IntegerField(default=0)
    dst_bytes = models.IntegerField(default=0)
    count = models.IntegerField(default=1)
    srv_count = models.IntegerField(default=1)

    # Geo-Data for Threat Intelligence
    latitude = models.FloatField(null=True, blank=True)
    longitude = models.FloatField(null=True, blank=True)
    country = models.CharField(max_length=100, null=True, blank=True)
    state = models.CharField(max_length=100, null=True, blank=True)
    city = models.CharField(max_length=100, null=True, blank=True)

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.timestamp} - {self.label}"

