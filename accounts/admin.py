from django.contrib import admin
from django.db import models as dj_models
from . import models

for attr_name in dir(models):
    obj = getattr(models, attr_name)
    if isinstance(obj, type) and issubclass(obj, dj_models.Model) and not obj._meta.abstract:
        try:
            admin.site.register(obj)
        except admin.sites.AlreadyRegistered:
            pass
