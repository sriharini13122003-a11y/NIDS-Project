from django.urls import path
from . import views

urlpatterns = [
    path('map/', views.map_view, name='map_view'),
    path('login/', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    path('', views.dashboard_view, name='dashboard'),
    path('api/logs/', views.get_logs_api, name='get_logs_api'),
    path('api/events/', views.events_stream, name='events_stream'),
    path('api/download_csv/', views.download_csv, name='download_csv'),
    path('api/export_pdf/', views.export_pdf, name='export_pdf'),
    path('api/accuracy/', views.get_accuracy, name='get_accuracy'),
    path('api/stats/', views.get_stats, name='get_stats'),
    path('api/simulate-attack/', views.simulate_attack_api, name='simulate_attack_api'),
    path('attack/<str:attack_name>/', views.attack_detail_view, name='attack_detail'),
]
