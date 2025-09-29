from django.urls import path
from .views import simple_post

urlpatterns = [
    path('simple/', simple_post, name='simple_post'),
]
